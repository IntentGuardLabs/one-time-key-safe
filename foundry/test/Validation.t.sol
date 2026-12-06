// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Test.sol";
import {Base, Canonical} from "./Base.t.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {IRoles, Status} from "./interfaces/IRoles.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";

/// Step 14 validations: the nested execution path and atomic owner replacement work with unmodified
/// canonical Safe v1.4.1 + Zodiac Roles v2.1.0 + MultiSendCallOnly, and nothing else is needed.
contract ValidationTest is Base {
    function test_architectureDeployment() public {
        assertSoleOwner(key("K0").addr);
        assertTreasuryUnchanged();
        assertEq(roles.avatar(), address(treasury));
        assertEq(roles.target(), address(treasury));
        assertTrue(roles.isModuleEnabled(address(operatorSafe)), "assignRoles enables the member as a Roles module");
        // Operator Safe: canonical singleton, no modules, no guard, no fallback handler, holds nothing.
        assertEq(address(uint160(uint256(vm.load(address(operatorSafe), 0)))), Canonical.SAFE_SINGLETON);
        (address[] memory mods,) = operatorSafe.getModulesPaginated(Canonical.SENTINEL, 10);
        assertEq(mods.length, 0);
        assertEq(vm.load(address(operatorSafe), keccak256("guard_manager.guard.address")), bytes32(0));
        assertEq(vm.load(address(operatorSafe), keccak256("fallback_manager.handler.address")), bytes32(0));
        assertEq(token.balanceOf(address(operatorSafe)), 0);
        // Operator Safe has no administrative authority over the Treasury or Roles.
        assertFalse(treasury.isOwner(address(operatorSafe)));
        assertFalse(treasury.isModuleEnabled(address(operatorSafe)));
        assertTrue(roles.owner() != address(operatorSafe));
    }

    /// Nested path: Operator Safe -> Roles.execTransactionWithRole -> Treasury.execTransactionFromModule -> target.
    function test_operatorSafeCallsRolesAsMember() public {
        Key memory k0 = key("K0");
        assertTrue(execOperator(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 10e18)))), k0.pk));
        assertEq(token.balanceOf(counterparty), 10e18);
        assertEq(token.balanceOf(address(treasury)), 9_990e18, "assets move from the Treasury, not the Operator Safe");
    }

    /// Atomic: financial op + swapOwner in one MultiSendCallOnly batch.
    function test_atomicOperationAndRotation() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        uint256 n = operatorSafe.nonce();

        vm.recordLogs();
        assertTrue(
            execOperator(
                batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 10e18))), rotation(k0.addr, k1.addr)),
                k0.pk
            )
        );
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertSoleOwner(k1.addr);
        assertEq(operatorSafe.nonce(), n + 1);
        assertEq(token.balanceOf(counterparty), 10e18);
        assertTreasuryUnchanged();

        // Evidence the SDK verifies: Treasury module success, owner removed/added, Operator Safe ExecutionSuccess.
        bool moduleOk;
        bool removed;
        bool added;
        bool execOk;
        for (uint256 i; i < logs.length; ++i) {
            bytes32 t0 = logs[i].topics[0];
            if (logs[i].emitter == address(treasury) && t0 == ISafe.ExecutionFromModuleSuccess.selector) moduleOk = true;
            if (logs[i].emitter == address(operatorSafe) && t0 == ISafe.RemovedOwner.selector) {
                removed = address(uint160(uint256(logs[i].topics[1]))) == k0.addr;
            }
            if (logs[i].emitter == address(operatorSafe) && t0 == ISafe.AddedOwner.selector) {
                added = address(uint160(uint256(logs[i].topics[1]))) == k1.addr;
            }
            if (logs[i].emitter == address(operatorSafe) && t0 == ISafe.ExecutionSuccess.selector) execOk = true;
        }
        assertTrue(moduleOk && removed && added && execOk, "expected events");
    }

    function test_consecutiveRotations() public {
        string[4] memory labels = ["K0", "K1", "K2", "K3"];
        for (uint256 i; i < 3; ++i) {
            Key memory cur = key(labels[i]);
            Key memory nxt = key(labels[i + 1]);
            assertTrue(
                execOperator(
                    batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18))), rotation(cur.addr, nxt.addr)),
                    cur.pk
                )
            );
            assertSoleOwner(nxt.addr);
        }
        assertEq(token.balanceOf(counterparty), 3e18);
        assertEq(operatorSafe.nonce(), 3);
        assertTreasuryUnchanged();
    }

    function test_rotationWithoutFinancialOperation() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        assertTrue(execOperator(single(rotation(k0.addr, k1.addr)), k0.pk));
        assertSoleOwner(k1.addr);
    }

    function test_multipleFinancialOperationsInOneBatch() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        Call[] memory calls = new Call[](3);
        calls[0] = financial(address(token), abi.encodeCall(MockERC20.approve, (vault, 50e18)));
        calls[1] = financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 20e18)));
        calls[2] = rotation(k0.addr, k1.addr);
        assertTrue(execOperator(calls, k0.pk));
        assertEq(token.allowance(address(treasury), vault), 50e18);
        assertEq(token.balanceOf(counterparty), 20e18);
        assertSoleOwner(k1.addr);
    }

    function test_treasuryOwnersDoNotSignRoutineOperations() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        uint256 treasuryNonce = treasury.nonce();
        assertTrue(
            execOperator(
                batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18))), rotation(k0.addr, k1.addr)),
                k0.pk
            )
        );
        assertEq(treasury.nonce(), treasuryNonce, "no Treasury Safe transaction, hence no admin signature");
    }

    /// shouldRevert = true: an inner failure reverts Roles, hence MultiSend, hence the whole Safe tx (GS013).
    function test_failurePropagates_withShouldRevert() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        deal(address(token), address(treasury), 5e18); // the 500e18 transfer is allowed by policy but will fail
        SafeTx memory t = batchTx(
            batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 500e18))), rotation(k0.addr, k1.addr))
        );
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert(GS013);
        submit(operatorSafe, t, sig);
        assertSoleOwner(k0.addr); // rotation did not happen either
        assertEq(operatorSafe.nonce(), 0);
    }

    /// shouldRevert = false is the hazard the SDK forbids: the financial op fails silently, rotation still happens.
    function test_shouldRevertFalse_failsSilently() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        deal(address(token), address(treasury), 5e18);
        vm.recordLogs();
        assertTrue(
            execOperator(
                batch(
                    financialWith(address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 500e18)), CALL, false),
                    rotation(k0.addr, k1.addr)
                ),
                k0.pk
            )
        );
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertSoleOwner(k1.addr);
        assertEq(token.balanceOf(counterparty), 0, "financial op did not execute");
        bool failure;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(treasury) && logs[i].topics[0] == ISafe.ExecutionFromModuleFailure.selector) failure = true;
        }
        assertTrue(failure, "only the Treasury's ExecutionFromModuleFailure event reveals it");
    }

    /// A failing owner replacement reverts the financial operation too.
    function test_rotationFailure_revertsFinancialOperation() public {
        Key memory k0 = key("K0");
        Key memory wrong = key("not-the-owner");
        SafeTx memory t = batchTx(
            batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 10e18))), rotation(wrong.addr, key("K1").addr))
        );
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert(GS013);
        submit(operatorSafe, t, sig);
        assertEq(token.balanceOf(counterparty), 0);
        assertSoleOwner(k0.addr);
    }

    /// The Safe's SimulateTxAccessor runs the batch in the Operator Safe's context without any signature. The SDK
    /// simulates this way *before* signing, so a doomed operation never discloses a signature.
    /// MultiSendCallOnly v1.4.1 discards inner revert data (`revert(0, 0)`), so the reason is obtained separately,
    /// by asking Roles directly as the Operator Safe (eth_call, no signature).
    function test_unsignedSimulationRevealsInnerReason() public {
        Key memory k0 = key("K0");
        Call[] memory calls =
            batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (attacker, 1e18))), rotation(k0.addr, key("K1").addr));
        bytes memory simulate = abi.encodeWithSignature(
            "simulate(address,uint256,bytes,uint8)", Canonical.MULTI_SEND_CALL_ONLY, 0, multiSendData(calls), DELEGATECALL
        );
        (bool ok, bytes memory ret) = address(operatorSafe).call(
            abi.encodeWithSignature("simulateAndRevert(address,bytes)", Canonical.SIMULATE_TX_ACCESSOR, simulate)
        );
        assertFalse(ok, "simulateAndRevert always reverts");
        // StorageAccessible.simulateAndRevert reverts with raw words: success | returndatasize | returndata
        (bool success, bytes memory response) = this.splitSimulation(ret);
        assertTrue(success, "the accessor call itself succeeded");
        (, bool innerSuccess, bytes memory innerReturn) = abi.decode(response, (uint256, bool, bytes));
        assertFalse(innerSuccess, "the batch would fail");
        assertEq(innerReturn.length, 0, "MultiSendCallOnly v1.4.1 discards the inner reason");
        assertEq(
            uint8(policyStatus(address(token), 0, abi.encodeCall(MockERC20.transfer, (attacker, 1e18)), CALL)),
            uint8(Status.ParameterNotAllowed),
            "the reason, from Roles directly"
        );
        assertSoleOwner(k0.addr);
    }

    function splitSimulation(bytes calldata ret) external pure returns (bool success, bytes memory response) {
        success = uint256(bytes32(ret[0:32])) == 1;
        uint256 len = uint256(bytes32(ret[32:64]));
        response = ret[64:64 + len];
    }
}
