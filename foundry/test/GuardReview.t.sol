// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Canonical} from "./Base.t.sol";
import {GuardBase, Reenterer} from "./RotationGuard.t.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {KeyRotationGuard} from "../src/KeyRotationGuard.sol";

/// Delegatecall target: writes owners[x] (Safe v1.4.1 OwnerManager mapping, slot 2) without linking x into the list.
/// Safe's checkNSignatures accepts any address with owners[x] != 0, while getOwners() walks the list and never sees x.
contract HiddenOwnerWriter {
    function plant(address x) external {
        bytes32 slot = keccak256(abi.encode(x, uint256(2)));
        assembly {
            sstore(slot, 0xdead)
        }
    }
}

/// A module enabled only for the duration of one batch: module transactions are not guarded in Safe v1.4.1.
contract TempModule {
    function run(address safe, address impl, bytes calldata data) external {
        require(ISafe(safe).execTransactionFromModule(impl, 0, data, 1), "module tx failed");
    }
}

/// EIP-1271 owner that approves everything.
contract PermissiveWallet {
    function isValidSignature(bytes32, bytes memory) external pure returns (bytes4) {
        return 0x1626ba7e;
    }

    function isValidSignature(bytes memory, bytes memory) external pure returns (bytes4) {
        return 0x20c13b0b;
    }
}

/// Adversarial review of KeyRotationGuard (2026-12-07): configuration changes that last only for the duration of a
/// batch, several owner changes in one batch, successors with code, re-entrancy and the guard's own state, every
/// administrative self-call, batch-encoding mismatches, and non-ECDSA authorization. Blueprint:
/// 03 key-rotation-guard.md (changelog, P5, P6, Q8); 04 EC-54…EC-56.
contract GuardReviewTest is GuardBase {
    bytes4 internal constant SWAP_OWNER = ISafe.swapOwner.selector;

    // ------------------------------------------------------------ helpers

    /// MultiSendCallOnly entry with explicit operation and target (target 0 means "the Safe itself" to MultiSendCallOnly).
    function entry(uint8 op, address to, bytes memory data) internal pure returns (bytes memory) {
        return abi.encodePacked(op, to, uint256(0), data.length, data);
    }

    function rawBatch(bytes memory packed) internal view returns (SafeTx memory) {
        return SafeTx(Canonical.MULTI_SEND_CALL_ONLY, 0, abi.encodeWithSelector(0x8d80ff0a, packed), DELEGATECALL, 0, operatorSafe.nonce());
    }

    function swapData(address oldOwner, address newOwner) internal pure returns (bytes memory) {
        return abi.encodeCall(ISafe.swapOwner, (Canonical.SENTINEL, oldOwner, newOwner));
    }

    function plantHiddenOwnerCalls(address hidden, TempModule m, HiddenOwnerWriter w) internal view returns (Call[] memory a) {
        a = new Call[](4);
        a[0] = selfCall(abi.encodeCall(ISafe.enableModule, (address(m))));
        a[1] = Call(address(m), 0, abi.encodeCall(TempModule.run, (address(operatorSafe), address(w), abi.encodeCall(HiddenOwnerWriter.plant, (hidden)))));
        a[2] = selfCall(abi.encodeCall(ISafe.disableModule, (Canonical.SENTINEL, address(m))));
        a[3] = rotation(k0.addr, k1.addr);
    }

    // ------------------------------------------------------------ 1. temporary configuration changes

    /// The finding: before the review, this batch passed every post-state check and left a hidden, never-rotated owner.
    function test_temporaryModule_hiddenOwner_rejected() public {
        Key memory hidden = key("hidden-owner");
        Call[] memory attack = plantHiddenOwnerCalls(hidden.addr, new TempModule(), new HiddenOwnerWriter());
        expectBatchRejected(attack, k0.pk, selfCallRejected(ISafe.enableModule.selector));
        assertEq(vm.load(address(operatorSafe), keccak256(abi.encode(hidden.addr, uint256(2)))), bytes32(0), "nothing planted");
    }

    /// Defence in depth: a hidden owner that already exists (an Operator Safe with an earlier, unguarded history) cannot
    /// sign, because the guard recovers the signer instead of assuming it is getOwners()[0].
    function test_hiddenOwnerFromEarlierHistory_cannotSign() public {
        Key memory hidden = key("hidden-owner");
        vm.store(address(operatorSafe), keccak256(abi.encode(hidden.addr, uint256(2))), bytes32(uint256(0xdead)));
        assertTrue(operatorSafe.isOwner(hidden.addr), "Safe accepts it as a signer");
        assertEq(operatorSafe.getOwners().length, 1, "but does not list it");
        expectBatchRejected(
            batch(transferCall(1e18), rotation(k0.addr, k1.addr)),
            hidden.pk,
            abi.encodeWithSelector(KeyRotationGuard.SignerNotOwner.selector, hidden.addr)
        );
        assertTrue(execOperator(batch(transferCall(1e18), rotation(k0.addr, k1.addr)), k0.pk), "the listed owner still works");
    }

    function test_temporaryFallbackHandler_rejected() public {
        Call[] memory c = triple(
            selfCall(abi.encodeCall(ISafe.setFallbackHandler, (Canonical.COMPATIBILITY_FALLBACK_HANDLER))),
            selfCall(abi.encodeCall(ISafe.setFallbackHandler, (address(0)))),
            rotation(k0.addr, k1.addr)
        );
        expectBatchRejected(c, k0.pk, selfCallRejected(ISafe.setFallbackHandler.selector));
    }

    function test_temporaryGuardRemoval_rejected() public {
        Call[] memory c = triple(
            selfCall(abi.encodeCall(ISafe.setGuard, (address(0)))),
            selfCall(abi.encodeCall(ISafe.setGuard, (address(guard)))),
            rotation(k0.addr, k1.addr)
        );
        expectBatchRejected(c, k0.pk, selfCallRejected(ISafe.setGuard.selector));
    }

    // ------------------------------------------------------------ 2. several owner changes in one batch

    function test_twoRotationsInOneBatch_rejected() public {
        Key memory a = key("intermediate");
        // K0 → A → K1: A would be an owner during execution and never registered
        expectBatchRejected(
            batch(rotation(k0.addr, a.addr), Call(address(operatorSafe), 0, swapData(a.addr, k1.addr))),
            k0.pk,
            guardError(KeyRotationGuard.MultipleRotations.selector)
        );
        // the same as packed entries (a top-level self-call and a batch entry are the same check)
        bytes memory packed = abi.encodePacked(entry(0, address(operatorSafe), swapData(k0.addr, a.addr)), entry(0, address(operatorSafe), swapData(a.addr, k1.addr)));
        expectRejected(rawBatch(packed), k0.pk, guardError(KeyRotationGuard.MultipleRotations.selector));
    }

    function test_rotationOfANonSigner_rejected() public {
        Key memory a = key("not-an-owner");
        // swapOwner must remove the signer (Safe would also fail it with GS205, but the guard refuses it first)
        expectRejected(
            rawBatch(entry(0, address(operatorSafe), swapData(a.addr, k1.addr))),
            k0.pk,
            guardError(KeyRotationGuard.RotationOfNonSigner.selector)
        );
    }

    function test_zeroTarget_isACallToAddressZero_notToTheSafe() public {
        // Canonical MultiSendCallOnly v1.4.1 calls address(0) for to = 0 (the "to = 0 means self" default arrived in a
        // later Safe version). The guard parses it the same way: such an entry is not a self-call and changes nothing.
        bytes memory enableAtZero = entry(0, address(0), abi.encodeCall(ISafe.enableModule, (attacker)));
        bytes memory rotateAtZero = entry(0, address(0), swapData(k0.addr, k1.addr));
        // a rotation addressed to 0 does not rotate
        expectRejected(rawBatch(rotateAtZero), k0.pk, guardError(KeyRotationGuard.OwnerNotRotated.selector));
        // an enableModule addressed to 0 enables nothing
        SafeTx memory t = rawBatch(abi.encodePacked(enableAtZero, entry(0, address(operatorSafe), swapData(k0.addr, k1.addr))));
        assertTrue(submit(operatorSafe, t, sign(k0.pk, hashOf(operatorSafe, t))));
        assertFalse(operatorSafe.isModuleEnabled(attacker));
        assertSoleOwner(k1.addr);
    }

    // ------------------------------------------------------------ 3. successors with code

    function test_successorWithCode_rejected() public {
        PermissiveWallet w = new PermissiveWallet();
        expectBatchRejected(
            batch(transferCall(1e18), rotation(k0.addr, address(w))),
            k0.pk,
            abi.encodeWithSelector(KeyRotationGuard.SuccessorHasCode.selector, address(w))
        );
        // an EIP-7702-delegated account (delegation designator 0xef0100 || implementation)
        Key memory delegated = key("7702-delegated");
        vm.etch(delegated.addr, abi.encodePacked(hex"ef0100", address(w)));
        expectBatchRejected(
            single(rotation(k0.addr, delegated.addr)),
            k0.pk,
            abi.encodeWithSelector(KeyRotationGuard.SuccessorHasCode.selector, delegated.addr)
        );
    }

    // ------------------------------------------------------------ 4. authorization forms other than one ECDSA signature

    function test_ethSignSignature_accepted() public {
        SafeTx memory t = batchTx(batch(transferCall(1e18), rotation(k0.addr, k1.addr)));
        bytes32 h = keccak256(abi.encodePacked("\x19Ethereum Signed Message:\n32", hashOf(operatorSafe, t)));
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k0.pk, h);
        assertTrue(submit(operatorSafe, t, abi.encodePacked(r, s, v + 4)));
        assertSoleOwner(k1.addr);
    }

    function test_approvedHash_rejected() public {
        SafeTx memory t = batchTx(batch(transferCall(1e18), rotation(k0.addr, k1.addr)));
        bytes32 h = hashOf(operatorSafe, t);
        vm.prank(k0.addr);
        operatorSafe.approveHash(h); // the owner approves on chain; anyone could then submit with v = 1
        bytes memory sig = abi.encodePacked(bytes32(uint256(uint160(k0.addr))), bytes32(0), uint8(1));
        vm.expectRevert(KeyRotationGuard.SignatureNotEcdsa.selector);
        submit(operatorSafe, t, sig);
    }

    function test_extraSignatureBytes_rejected() public {
        SafeTx memory t = batchTx(batch(transferCall(1e18), rotation(k0.addr, k1.addr)));
        bytes memory sig = abi.encodePacked(sign(k0.pk, hashOf(operatorSafe, t)), new bytes(65));
        vm.expectRevert(KeyRotationGuard.SignatureNotEcdsa.selector);
        submit(operatorSafe, t, sig);
    }

    function test_contractOwnerSignature_rejected() public {
        // a Safe whose owner is a contract (installed outside this architecture): EIP-1271 authorization is refused
        PermissiveWallet w = new PermissiveWallet();
        operatorSafe = deploySafe(_one(address(w)), 1, address(0));
        bytes memory contractSig = abi.encodePacked(bytes32(uint256(uint160(address(w)))), bytes32(uint256(65)), uint8(0), uint256(0));
        SafeTx memory install = SafeTx(address(operatorSafe), 0, abi.encodeCall(ISafe.setGuard, (address(guard))), CALL, 0, 0);
        assertTrue(submit(operatorSafe, install, contractSig), "installation is unguarded");
        SafeTx memory t = SafeTx(address(operatorSafe), 0, swapData(address(w), k2.addr), CALL, 0, 1);
        vm.expectRevert(KeyRotationGuard.SignatureNotEcdsa.selector);
        submit(operatorSafe, t, contractSig);
    }

    // ------------------------------------------------------------ 5. re-entrancy and the guard's own state

    function test_guardStateIsPerSafe_crossSafeExecutionIsIndependent() public {
        // a second Operator Safe on the same guard instance
        ISafe first = operatorSafe;
        Key memory e = key("second-deployer");
        Key memory j0 = key("J0");
        Key memory j1 = key("J1");
        operatorSafe = deploySafe(_one(e.addr), 1, address(0));
        assertTrue(execOperator(single(selfCall(abi.encodeCall(ISafe.setGuard, (address(guard))))), e.pk));
        assertTrue(execOperator(single(rotation(e.addr, j0.addr)), e.pk));
        ISafe second = operatorSafe;

        // the second Safe's own valid rotation, signed by J0, executed from inside the first Safe's transaction
        SafeTx memory inner = SafeTx(address(second), 0, abi.encodeCall(ISafe.swapOwner, (Canonical.SENTINEL, j0.addr, j1.addr)), CALL, 0, second.nonce());
        bytes memory innerSig = sign(j0.pk, hashOf(second, inner));
        Reenterer r = new Reenterer();
        bytes memory innerCall = abi.encodeCall(
            ISafe.execTransaction, (inner.to, 0, inner.data, CALL, 0, 0, 0, address(0), payable(address(0)), innerSig)
        );
        operatorSafe = first;
        assertTrue(execOperator(batch(Call(address(r), 0, abi.encodeCall(Reenterer.forward, (address(second), innerCall))), rotation(k0.addr, k1.addr)), k0.pk));
        assertEq(r.lastRevert().length, 0, "the other Safe's lock is independent");
        assertEq(second.getOwners()[0], j1.addr);
        assertEq(first.getOwners()[0], k1.addr);
        assertTrue(guard.isUsed(address(first), k0.addr) && guard.isUsed(address(second), j0.addr));
        assertFalse(guard.isUsed(address(first), j0.addr) || guard.isUsed(address(second), k0.addr), "registries are per Safe");
    }

    function test_anyCallToTheGuard_rejected() public {
        expectBatchRejected(
            batch(rotation(k0.addr, k1.addr), Call(address(guard), 0, abi.encodeCall(KeyRotationGuard.isUsed, (address(operatorSafe), k0.addr)))),
            k0.pk,
            guardError(KeyRotationGuard.CallToGuard.selector)
        );
    }

    // ------------------------------------------------------------ 6. every administrative self-call, before execution

    function test_everySelfCallOtherThanSwapOwner_rejectedBeforeExecution() public {
        bytes[] memory calls = new bytes[](14);
        calls[0] = abi.encodeCall(ISafe.addOwnerWithThreshold, (attacker, 1));
        calls[1] = abi.encodeWithSignature("removeOwner(address,address,uint256)", Canonical.SENTINEL, k0.addr, 1);
        calls[2] = abi.encodeCall(ISafe.changeThreshold, (1));
        calls[3] = abi.encodeCall(ISafe.enableModule, (attacker));
        calls[4] = abi.encodeCall(ISafe.disableModule, (Canonical.SENTINEL, attacker));
        calls[5] = abi.encodeCall(ISafe.setGuard, (address(guard)));
        calls[6] = abi.encodeCall(ISafe.setFallbackHandler, (address(0)));
        calls[7] = abi.encodeCall(ISafe.approveHash, (bytes32(uint256(1))));
        calls[8] = abi.encodeCall(ISafe.execTransactionFromModule, (attacker, 0, "", 0));
        calls[9] = abi.encodeWithSignature("simulateAndRevert(address,bytes)", attacker, "");
        calls[10] = abi.encodeCall(ISafe.setup, (new address[](0), 0, address(0), "", address(0), address(0), 0, payable(address(0))));
        calls[11] = "";
        calls[12] = hex"deadbeef";
        calls[13] = hex"e318b5"; // truncated swapOwner selector
        for (uint256 i; i < calls.length; ++i) {
            bytes4 sel = calls[i].length >= 4 ? bytes4(calls[i]) : bytes4(0);
            // as a MultiSendCallOnly entry, before or after the rotation
            expectBatchRejected(batch(selfCall(calls[i]), rotation(k0.addr, k1.addr)), k0.pk, selfCallRejected(sel));
            expectBatchRejected(batch(rotation(k0.addr, k1.addr), selfCall(calls[i])), k0.pk, selfCallRejected(sel));
            // as the top-level CALL
            expectRejected(SafeTx(address(operatorSafe), 0, calls[i], CALL, 0, operatorSafe.nonce()), k0.pk, selfCallRejected(sel));
        }
        // a swapOwner too short to decode
        expectRejected(
            SafeTx(address(operatorSafe), 0, abi.encodePacked(SWAP_OWNER, bytes32(0)), CALL, 0, operatorSafe.nonce()),
            k0.pk,
            selfCallRejected(SWAP_OWNER)
        );
    }

    // ------------------------------------------------------------ batch encoding

    function test_malformedBatches_rejected() public {
        bytes memory good = entry(0, address(operatorSafe), swapData(k0.addr, k1.addr));
        bytes memory malformed = abi.encodeWithSelector(KeyRotationGuard.MalformedBatch.selector);
        // an entry whose data runs past the end
        bytes memory truncated = new bytes(good.length - 1);
        for (uint256 i; i < truncated.length; ++i) truncated[i] = good[i];
        expectRejected(rawBatch(truncated), k0.pk, malformed);
        // trailing bytes shorter than an entry header
        expectRejected(rawBatch(abi.encodePacked(good, hex"00")), k0.pk, malformed);
        // a DELEGATECALL entry (MultiSendCallOnly would revert anyway)
        expectRejected(rawBatch(abi.encodePacked(entry(1, address(token), ""), good)), k0.pk, malformed);
        // DELEGATECALL to MultiSendCallOnly with another selector
        SafeTx memory t = rawBatch(good);
        t.data = abi.encodeWithSelector(0x12345678, good);
        expectRejected(t, k0.pk, malformed);
    }

    function test_nonStandardAbiOffset_parsedLikeMultiSend() public {
        // multiSend(bytes) with the bytes argument at offset 0x40 instead of 0x20, and a junk word in between:
        // the ABI decoder in MultiSendCallOnly follows the offset, and so does the guard
        bytes memory hiddenEnable = entry(0, address(operatorSafe), abi.encodeCall(ISafe.enableModule, (attacker)));
        bytes memory packed = abi.encodePacked(hiddenEnable, entry(0, address(operatorSafe), swapData(k0.addr, k1.addr)));
        bytes memory decoy = entry(0, address(operatorSafe), swapData(k0.addr, k1.addr));
        SafeTx memory t = rawBatch(packed);
        t.data = abi.encodePacked(bytes4(0x8d80ff0a), uint256(0x40), uint256(decoy.length), packed.length, packed);
        expectRejected(t, k0.pk, selfCallRejected(ISafe.enableModule.selector));

        bytes memory valid = entry(0, address(operatorSafe), swapData(k0.addr, k1.addr));
        t.data = abi.encodePacked(bytes4(0x8d80ff0a), uint256(0x40), uint256(0), valid.length, valid);
        assertTrue(submit(operatorSafe, t, sign(k0.pk, hashOf(operatorSafe, t))), "MultiSendCallOnly executes it");
        assertSoleOwner(k1.addr);
    }

    // ------------------------------------------------------------ post-state checks (configuration predating the guard)

    function test_preexistingModuleOrHandler_blocksEveryTransaction() public {
        // a guard installed on a Safe that already had a module (a V1 Operator Safe, for example): every transaction
        // fails Q6 until the configuration is clean; the only way out is the module itself or the Treasury (EC-51)
        Key memory o = key("migrated-owner");
        operatorSafe = deploySafe(_one(o.addr), 1, address(0));
        assertTrue(execOperator(batch(selfCall(abi.encodeCall(ISafe.enableModule, (attacker))), selfCall(abi.encodeCall(ISafe.setGuard, (address(guard))))), o.pk));
        expectBatchRejected(single(rotation(o.addr, k2.addr)), o.pk, guardError(KeyRotationGuard.ModuleEnabled.selector));

        Key memory p = key("migrated-owner-2");
        operatorSafe = deploySafe(_one(p.addr), 1, Canonical.COMPATIBILITY_FALLBACK_HANDLER);
        assertTrue(execOperator(single(selfCall(abi.encodeCall(ISafe.setGuard, (address(guard))))), p.pk));
        expectBatchRejected(single(rotation(p.addr, k2.addr)), p.pk, guardError(KeyRotationGuard.FallbackHandlerSet.selector));
    }

    // ------------------------------------------------------------ the full property, many operations

    function test_property_overManyOperations() public {
        Key memory cur = k0;
        for (uint256 i; i < 10; ++i) {
            Key memory next = key(string.concat("P-", vm.toString(i)));
            assertTrue(execOperator(batch(transferCall(1e17), rotation(cur.addr, next.addr)), cur.pk));
            // the previous signer is revoked, registered, and can never sign or return
            assertFalse(operatorSafe.isOwner(cur.addr));
            assertTrue(guard.isUsed(address(operatorSafe), cur.addr));
            assertSoleOwner(next.addr);
            (address[] memory modules,) = operatorSafe.getModulesPaginated(Canonical.SENTINEL, 10);
            assertEq(modules.length, 0);
            assertEq(vm.load(address(operatorSafe), HANDLER_SLOT), bytes32(0));
            assertEq(address(uint160(uint256(vm.load(address(operatorSafe), GUARD_SLOT)))), address(guard));
            cur = next;
        }
    }
}
