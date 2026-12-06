// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Vm} from "forge-std/Test.sol";
import {Base} from "./Base.t.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";

/// Atomicity and failure modes of the single Operator Safe transaction.
contract AtomicityTest is Base {
    Key internal k0;
    Key internal k1;

    function setUp() public override {
        super.setUp();
        k0 = key("K0");
        k1 = key("K1");
    }

    function opAndRotate(uint256 amount) internal view returns (Call[] memory) {
        return batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, amount))), rotation(k0.addr, k1.addr));
    }

    /// For every outer gas limit, the result is all-or-nothing: either the transfer AND the rotation happened, or
    /// neither did (and the nonce was not consumed). With safeTxGas = 0, Safe reverts (GS013) when the inner batch
    /// runs out of gas, thanks to the 1/64 gas it retains.
    function test_insufficientGas_isAllOrNothing() public {
        SafeTx memory t = batchTx(opAndRotate(10e18));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        bytes memory call = abi.encodeCall(
            ISafe.execTransaction, (t.to, t.value, t.data, t.operation, 0, 0, 0, address(0), payable(address(0)), sig)
        );
        uint256 successes;
        for (uint256 g = 20_000; g <= 260_000; g += 1_000) {
            uint256 snap = vm.snapshotState();
            (bool ok,) = address(operatorSafe).call{gas: g}(call);
            bool rotated = operatorSafe.isOwner(k1.addr);
            bool moved = token.balanceOf(counterparty) == 10e18;
            assertEq(rotated, moved, "partial execution");
            assertEq(ok, rotated, "success iff executed");
            assertEq(operatorSafe.nonce(), ok ? 1 : 0, "nonce consumed iff executed");
            if (ok) ++successes;
            vm.revertToState(snap);
        }
        assertGt(successes, 0, "some gas limits suffice");
    }

    function test_incorrectNonceRejected() public {
        SafeTx memory t = batchTx(opAndRotate(1e18));
        t.nonce += 1; // signed for a future nonce
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert(GS026);
        submit(operatorSafe, t, sig);
    }

    /// The case the SDK must never create, and must detect if it happens anyway: with safeTxGas != 0 the Safe
    /// catches the inner failure, emits ExecutionFailure, CONSUMES THE NONCE, and the outer transaction succeeds.
    /// The receipt says "success"; the signature is disclosed; the key is still the owner.
    function test_safeTxGasNonZero_receiptSuccessButSafeFailure() public {
        deal(address(token), address(treasury), 5e18);
        SafeTx memory t = batchTx(opAndRotate(500e18));
        t.safeTxGas = 300_000;
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.recordLogs();
        bool ok = submit(operatorSafe, t, sig);
        Vm.Log[] memory logs = vm.getRecordedLogs();
        assertFalse(ok, "execTransaction returns false...");
        // ...but does not revert, so the outer receipt status is 1.
        bool executionFailure;
        for (uint256 i; i < logs.length; ++i) {
            if (logs[i].emitter == address(operatorSafe) && logs[i].topics[0] == ISafe.ExecutionFailure.selector) {
                executionFailure = true;
            }
        }
        assertTrue(executionFailure, "only the ExecutionFailure event shows it");
        assertEq(operatorSafe.nonce(), 1, "nonce consumed");
        assertSoleOwner(k0.addr); // exposed and still authorized
    }

    /// A signed transaction that reverted stays valid until its nonce is consumed: anyone holding the bytes can
    /// replay it once it would succeed. Recovery: sign a rotation-only transaction for the SAME nonce, which consumes
    /// it and invalidates the earlier signature.
    function test_revertedSignedTxStaysLive_untilNonceConsumed() public {
        deal(address(token), address(treasury), 5e18);
        SafeTx memory t = batchTx(opAndRotate(500e18));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert(GS013);
        submit(operatorSafe, t, sig);

        // later, the Treasury is funded again: a third party replays the disclosed signature
        uint256 snap = vm.snapshotState();
        deal(address(token), address(treasury), 5_000e18);
        vm.prank(attacker);
        assertTrue(submit(operatorSafe, t, sig), "replay succeeds");
        assertEq(token.balanceOf(counterparty), 500e18);
        vm.revertToState(snap);

        // recovery: rotation-only at the same nonce invalidates the disclosed signature
        Key memory k2 = key("K2");
        SafeTx memory r = batchTx(single(rotation(k0.addr, k2.addr)));
        assertEq(r.nonce, t.nonce, "same nonce");
        assertTrue(submit(operatorSafe, r, sign(k0.pk, hashOf(operatorSafe, r))));
        deal(address(token), address(treasury), 5_000e18);
        vm.prank(attacker);
        vm.expectRevert(GS026);
        submit(operatorSafe, t, sig);
        assertSoleOwner(k2.addr);
    }

    /// Re-broadcasting the identical signed bytes (e.g. after a drop) does not create a new signature.
    function test_dropAndRebroadcastSameBytes() public {
        SafeTx memory t = batchTx(opAndRotate(1e18));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        // "dropped": never mined. Later re-broadcast of the same bytes:
        assertTrue(submit(operatorSafe, t, sig));
        assertSoleOwner(k1.addr);
    }
}
