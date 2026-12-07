// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Canonical} from "./Base.t.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {IRoles} from "./interfaces/IRoles.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";
import {KeyRotationGuard, ISafeGuard, IERC165} from "../src/KeyRotationGuard.sol";

/// On-chain mandatory rotation (blueprints/03-api-contracts/key-rotation-guard.md): every attempt in the spec's
/// "Attempts and results" table, against the canonical Safe v1.4.1 and Zodiac Roles V2.1 bytecode.
///
/// Setup mirrors the SDK installation: Operator Safe deployed with a bootstrap owner D, `setGuard` signed by D (its own
/// transaction, unguarded), then the bootstrap rotation D → K0 under the guard; the Treasury assigns the role.
abstract contract GuardBase is Base {
    KeyRotationGuard internal guard;
    Key internal d;
    Key internal k0;
    Key internal k1;
    Key internal k2;

    bytes32 internal constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    bytes32 internal constant HANDLER_SLOT = 0x6c9a6c4a39284e37ed1cf53d337577d14212a4870fb976a4366c693b939918d5;

    function setUp() public override {
        super.setUp();
        (d, k0, k1, k2) = (key("bootstrap-deployer"), key("G-K0"), key("G-K1"), key("G-K2"));
        guard = new KeyRotationGuard();

        operatorSafe = deploySafe(_one(d.addr), 1, address(0));
        Call memory install = Call(address(operatorSafe), 0, abi.encodeCall(ISafe.setGuard, (address(guard))));
        assertTrue(execOperator(single(install), d.pk), "setGuard");
        assertTrue(execOperator(single(rotation(d.addr, k0.addr)), d.pk), "bootstrap rotation under the guard");

        Call[] memory cfg = new Call[](1);
        cfg[0] = Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(operatorSafe), _b32(ROLE), _bool(true))));
        execTreasury(cfg);
    }

    // ------------------------------------------------------------ helpers

    function transferCall(uint256 amount) internal view returns (Call memory) {
        return financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, amount)));
    }

    function selfCall(bytes memory data) internal view returns (Call memory) {
        return Call(address(operatorSafe), 0, data);
    }

    function triple(Call memory a, Call memory b, Call memory c) internal pure returns (Call[] memory r) {
        r = new Call[](3);
        (r[0], r[1], r[2]) = (a, b, c);
    }

    /// Sign `t` with `pk` and submit it, expecting `err`; the nonce and owner must be unchanged afterwards.
    function expectRejected(SafeTx memory t, uint256 pk, bytes memory err) internal {
        uint256 nonce = operatorSafe.nonce();
        address[] memory owners = operatorSafe.getOwners();
        bytes memory sig = sign(pk, hashOf(operatorSafe, t));
        vm.expectRevert(err);
        submit(operatorSafe, t, sig);
        assertEq(operatorSafe.nonce(), nonce, "nonce not consumed");
        assertEq(operatorSafe.getOwners()[0], owners[0], "owner unchanged");
    }

    function expectBatchRejected(Call[] memory calls, uint256 pk, bytes memory err) internal {
        expectRejected(batchTx(calls), pk, err);
    }

    function guardError(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(selector);
    }

    function selfCallRejected(bytes4 selector) internal pure returns (bytes memory) {
        return abi.encodeWithSelector(KeyRotationGuard.SelfCallNotAllowed.selector, selector);
    }
}

contract RotationGuardTest is GuardBase {
    // ------------------------------------------------------------ installation

    function test_installation() public view {
        assertEq(address(uint160(uint256(vm.load(address(operatorSafe), GUARD_SLOT)))), address(guard), "guard installed");
        assertEq(type(ISafeGuard).interfaceId, bytes4(0xe6d7a83a), "Safe v1.4.1 Guard interface id");
        assertTrue(guard.supportsInterface(0xe6d7a83a));
        assertTrue(guard.supportsInterface(type(IERC165).interfaceId));
        assertFalse(guard.supportsInterface(0xffffffff));
        assertSoleOwner(k0.addr);
        assertTrue(guard.isUsed(address(operatorSafe), d.addr), "bootstrap owner registered by the guarded rotation");
        assertFalse(guard.isUsed(address(operatorSafe), k0.addr), "K0 has not signed");
        assertEq(guard.MULTI_SEND_CALL_ONLY(), Canonical.MULTI_SEND_CALL_ONLY);
    }

    // ------------------------------------------------------------ accepted

    function test_authorizedOperationWithRotation_succeeds() public {
        assertTrue(execOperator(batch(transferCall(10e18), rotation(k0.addr, k1.addr)), k0.pk));
        assertEq(token.balanceOf(counterparty), 10e18);
        assertSoleOwner(k1.addr);
        assertTrue(guard.isUsed(address(operatorSafe), k0.addr));
        assertFalse(guard.isUsed(address(operatorSafe), k1.addr));
        assertTreasuryUnchanged();
    }

    function test_rotationOnly_throughMultiSendOrDirectCall_succeeds() public {
        assertTrue(execOperator(single(rotation(k0.addr, k1.addr)), k0.pk), "rotation-only via MultiSendCallOnly");
        // a plain CALL to the Safe itself (operation 0) is also a valid shape
        SafeTx memory t = SafeTx(
            address(operatorSafe), 0, abi.encodeCall(ISafe.swapOwner, (Canonical.SENTINEL, k1.addr, k2.addr)), CALL, 0, operatorSafe.nonce()
        );
        assertTrue(submit(operatorSafe, t, sign(k1.pk, hashOf(operatorSafe, t))));
        assertSoleOwner(k2.addr);
    }

    // ------------------------------------------------------------ rejected

    function test_executeWithoutRotation_reverts() public {
        expectBatchRejected(single(transferCall(10e18)), k0.pk, guardError(KeyRotationGuard.OwnerNotRotated.selector));
        assertEq(token.balanceOf(counterparty), 0, "financial call reverted with the transaction");
        // an empty batch, or a call to any other contract, without rotation: same
        expectBatchRejected(new Call[](0), k0.pk, guardError(KeyRotationGuard.OwnerNotRotated.selector));
    }

    function test_rotateToSameKey_reverts() public {
        // Safe's swapOwner refuses an existing owner (GS204) before the guard is consulted; MultiSendCallOnly reverts
        // without data, so the outer error is GS013
        expectBatchRejected(batch(transferCall(1e18), rotation(k0.addr, k0.addr)), k0.pk, GS013);
    }

    function test_rotateToPreviouslyUsedKey_reverts() public {
        assertTrue(execOperator(single(rotation(k0.addr, k1.addr)), k0.pk));
        expectBatchRejected(
            batch(transferCall(1e18), rotation(k1.addr, k0.addr)), k1.pk, abi.encodeWithSelector(KeyRotationGuard.OwnerReused.selector, k0.addr)
        );
        // the bootstrap owner, registered at installation, is refused too
        expectBatchRejected(
            single(rotation(k1.addr, d.addr)), k1.pk, abi.encodeWithSelector(KeyRotationGuard.OwnerReused.selector, d.addr)
        );
    }

    // Configuration changes are refused before execution (P6); the post-state checks (Q2, Q5-Q7) stay as a second
    // layer and are exercised in GuardReview.t.sol (configurations that predate the guard).

    function test_removeOrReplaceGuard_reverts() public {
        expectBatchRejected(
            batch(selfCall(abi.encodeCall(ISafe.setGuard, (address(0)))), rotation(k0.addr, k1.addr)),
            k0.pk,
            selfCallRejected(ISafe.setGuard.selector)
        );
        KeyRotationGuard other = new KeyRotationGuard(); // a guard the attacker controls would be any other address
        expectBatchRejected(
            batch(rotation(k0.addr, k1.addr), selfCall(abi.encodeCall(ISafe.setGuard, (address(other))))),
            k0.pk,
            selfCallRejected(ISafe.setGuard.selector)
        );
    }

    function test_enableModule_reverts() public {
        expectBatchRejected(
            batch(selfCall(abi.encodeCall(ISafe.enableModule, (attacker))), rotation(k0.addr, k1.addr)),
            k0.pk,
            selfCallRejected(ISafe.enableModule.selector)
        );
    }

    function test_installFallbackHandler_reverts() public {
        // the EIP-1271 signed-module path of Adversarial.t.sol::test_fallbackHandlerOpensSignedModuleTxPath
        expectBatchRejected(
            batch(selfCall(abi.encodeCall(ISafe.setFallbackHandler, (Canonical.COMPATIBILITY_FALLBACK_HANDLER))), rotation(k0.addr, k1.addr)),
            k0.pk,
            selfCallRejected(ISafe.setFallbackHandler.selector)
        );
        assertEq(vm.load(address(operatorSafe), HANDLER_SLOT), bytes32(0));
    }

    function test_addOwner_reverts() public {
        expectBatchRejected(
            batch(rotation(k0.addr, k1.addr), selfCall(abi.encodeCall(ISafe.addOwnerWithThreshold, (attacker, 1)))),
            k0.pk,
            selfCallRejected(ISafe.addOwnerWithThreshold.selector)
        );
        expectBatchRejected(
            batch(rotation(k0.addr, k1.addr), selfCall(abi.encodeCall(ISafe.changeThreshold, (1)))),
            k0.pk,
            selfCallRejected(ISafe.changeThreshold.selector)
        );
    }

    function test_delegatecallToOtherTarget_reverts() public {
        // DELEGATECALL into anything but MultiSendCallOnly could rewrite the Safe's storage directly
        SafeTx memory t = SafeTx(address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1)), DELEGATECALL, 0, operatorSafe.nonce());
        expectRejected(t, k0.pk, abi.encodeWithSelector(KeyRotationGuard.DelegateCallNotAllowed.selector, address(token)));
    }

    function test_refundFields_revert() public {
        SafeTx memory t = batchTx(batch(transferCall(1e18), rotation(k0.addr, k1.addr)));
        t.safeTxGas = 500_000; // would let a failed inner call consume the nonce with a successful receipt
        expectRejected(t, k0.pk, guardError(KeyRotationGuard.RefundFieldsNotZero.selector));
    }

    function test_nestedExecution_reverts() public {
        // outer transaction (nonce n) executes an inner transaction (nonce n+1) signed by the same key, then rotates
        uint256 n = operatorSafe.nonce();
        SafeTx memory inner = SafeTx(
            Canonical.MULTI_SEND_CALL_ONLY, 0, multiSendData(single(transferCall(1e18))), DELEGATECALL, 0, n + 1
        );
        bytes memory innerSig = sign(k0.pk, hashOf(operatorSafe, inner));
        Call memory reenter = Call(
            address(operatorSafe),
            0,
            abi.encodeCall(
                ISafe.execTransaction,
                (inner.to, 0, inner.data, inner.operation, 0, 0, 0, address(0), payable(address(0)), innerSig)
            )
        );
        // a direct self-call to execTransaction is refused before execution
        expectBatchRejected(batch(reenter, rotation(k0.addr, k1.addr)), k0.pk, selfCallRejected(ISafe.execTransaction.selector));
        // through another contract it reaches the inner checkTransaction, which fails NestedExecution (the lock).
        // The relay records the inner revert reason and carries on; the outer transaction rotates and succeeds.
        Reenterer r = new Reenterer();
        Call memory viaContract = Call(address(r), 0, abi.encodeCall(Reenterer.forward, (address(operatorSafe), reenter.data)));
        assertTrue(execOperator(batch(viaContract, rotation(k0.addr, k1.addr)), k0.pk));
        assertEq(r.lastRevert(), abi.encodeWithSelector(KeyRotationGuard.NestedExecution.selector), "inner rejected by the lock");
        assertEq(token.balanceOf(counterparty), 0, "the nested transfer never executed");
        assertEq(operatorSafe.nonce(), n + 1, "only the outer transaction consumed a nonce");
    }

    function test_callingTheGuardFromInsideATransaction_isRefused() public {
        // calling checkAfterExecution early would clear the lock; any call to the guard is refused before execution
        Call memory hook = Call(address(guard), 0, abi.encodeCall(ISafeGuard.checkAfterExecution, (bytes32(0), true)));
        expectBatchRejected(batch(rotation(k0.addr, k1.addr), hook), k0.pk, guardError(KeyRotationGuard.CallToGuard.selector));
        Call memory pre = Call(
            address(guard),
            0,
            abi.encodeCall(
                ISafeGuard.checkTransaction,
                (address(0), 0, "", 0, 0, 0, 0, address(0), payable(address(0)), "", address(0))
            )
        );
        expectBatchRejected(batch(rotation(k0.addr, k1.addr), pre), k0.pk, guardError(KeyRotationGuard.CallToGuard.selector));
    }

    function test_directHookCallsByOthers_areHarmless() public {
        // anyone can call the hooks; state is keyed by msg.sender, so it only touches the caller's own namespace
        vm.startPrank(attacker);
        vm.expectRevert(KeyRotationGuard.NoPrecheck.selector);
        guard.checkAfterExecution(bytes32(0), true);
        vm.expectRevert(); // attacker is not a Safe: getOwners() fails
        guard.checkTransaction(address(0), 0, "", 0, 0, 0, 0, address(0), payable(address(0)), "", address(0));
        vm.stopPrank();
        assertTrue(execOperator(batch(transferCall(1e18), rotation(k0.addr, k1.addr)), k0.pk));
    }

    function test_failedFinancialCall_revertsEverything() public {
        // over the policy cap: Roles reverts (shouldRevert = true), the batch and the rotation revert, nonce unconsumed
        expectBatchRejected(batch(transferCall(LIMIT + 1), rotation(k0.addr, k1.addr)), k0.pk, GS013);
    }

    function test_rejectedSignedTransaction_neverPassesLater() public {
        SafeTx memory t = batchTx(single(transferCall(5e18)));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert(KeyRotationGuard.OwnerNotRotated.selector);
        submit(operatorSafe, t, sig);
        // the signature is still valid for nonce n, but the guard rejects the same content every time
        vm.roll(block.number + 100);
        vm.expectRevert(KeyRotationGuard.OwnerNotRotated.selector);
        submit(operatorSafe, t, sig);
        // the SDK's rotation at that nonce invalidates it for good
        assertTrue(execOperator(single(rotation(k0.addr, k1.addr)), k0.pk));
        vm.expectRevert(GS026);
        submit(operatorSafe, t, sig);
    }

    function test_consecutiveOperations_eachRotates() public {
        Key memory cur = k0;
        for (uint256 i; i < 5; ++i) {
            Key memory next = key(string.concat("G-chain-", vm.toString(i)));
            assertTrue(execOperator(batch(transferCall(1e18), rotation(cur.addr, next.addr)), cur.pk));
            assertTrue(guard.isUsed(address(operatorSafe), cur.addr));
            cur = next;
        }
        assertEq(token.balanceOf(counterparty), 5e18);
        assertSoleOwner(cur.addr);
    }

    // ------------------------------------------------------------ failure of the guard itself

    function test_defectiveGuard_adminsRevokeAndReplaceOperatorSafe() public {
        vm.etch(address(guard), hex"fe"); // a guard that rejects everything
        SafeTx memory t = batchTx(batch(transferCall(1e18), rotation(k0.addr, k1.addr)));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert();
        submit(operatorSafe, t, sig);

        // Treasury admins: revoke the stuck Operator Safe, assign a fresh one. No asset moves.
        uint256 balance = token.balanceOf(address(treasury));
        ISafe stuck = operatorSafe;
        KeyRotationGuard fixedGuard = new KeyRotationGuard();
        operatorSafe = deploySafe(_one(d.addr), 1, address(0));
        assertTrue(execOperator(single(selfCall(abi.encodeCall(ISafe.setGuard, (address(fixedGuard))))), d.pk));
        assertTrue(execOperator(single(rotation(d.addr, k2.addr)), d.pk));
        Call[] memory cfg = new Call[](2);
        cfg[0] = Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(stuck), _b32(ROLE), _bool(false))));
        cfg[1] = Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(operatorSafe), _b32(ROLE), _bool(true))));
        execTreasury(cfg);
        assertEq(token.balanceOf(address(treasury)), balance, "assets stayed on the Treasury");
        assertTrue(execOperator(batch(transferCall(1e18), rotation(k2.addr, k1.addr)), k2.pk));
        assertEq(token.balanceOf(counterparty), 1e18);
    }

    // ------------------------------------------------------------ why not on the Treasury

    function test_moduleTransactions_areNotGuarded() public {
        // Safe v1.4.1 guards execTransaction only: a module executes without consulting the guard, so a guard on the
        // Treasury could not constrain the Zodiac path. (Scratch Safe: owner D, module = an EOA, guard rejects all.)
        Key memory owner = key("scratch-owner");
        address module = makeAddr("scratch-module");
        operatorSafe = deploySafe(_one(owner.addr), 1, address(0));
        KeyRotationGuard g = new KeyRotationGuard();
        assertTrue(execOperator(batch(selfCall(abi.encodeCall(ISafe.enableModule, (module))), selfCall(abi.encodeCall(ISafe.setGuard, (address(g))))), owner.pk));
        vm.etch(address(g), hex"fe");
        vm.deal(address(operatorSafe), 1 ether);
        vm.prank(module);
        assertTrue(operatorSafe.execTransactionFromModule(attacker, 1 ether, "", CALL), "module path ignores the guard");
        assertEq(attacker.balance, 1 ether);
    }
}

/// Calls `target` with `data` and records the revert reason instead of propagating it.
contract Reenterer {
    bytes public lastRevert;

    function forward(address target, bytes calldata data) external {
        (bool ok, bytes memory ret) = target.call(data);
        if (!ok) lastRevert = ret;
    }
}
