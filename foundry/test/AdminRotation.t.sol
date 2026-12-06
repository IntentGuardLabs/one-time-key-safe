// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Canonical} from "./Base.t.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {IRoles, ExecutionOptions, Status} from "./interfaces/IRoles.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";

/// Treasury administrative operations with atomic replacement of the signing owners (blueprints/01, "Treasury
/// administrative operations"): one MultiSendCallOnly batch [admin calls…, swapOwner(prev, signer -> fresh)…],
/// canonical Safe v1.4.1 and Roles V2.1 only. `prev` is the predecessor in Safe's owner linked list after the
/// earlier swaps of the same batch (a swap keeps the position), exactly as sdk/src/admin.ts plans it.
contract AdminRotationTest is Base {
    // ---------------------------------------------------------------- helpers

    /// swapOwner calls for (olds[j] -> news[j]), in owner-list order, with in-place predecessor tracking.
    function rotationCalls(ISafe safe, address[] memory olds, address[] memory news) internal view returns (Call[] memory calls) {
        address[] memory list = safe.getOwners();
        calls = new Call[](olds.length);
        uint256 k;
        for (uint256 i; i < list.length; ++i) {
            for (uint256 j; j < olds.length; ++j) {
                if (olds[j] != list[i]) continue;
                address prev = i == 0 ? Canonical.SENTINEL : list[i - 1];
                calls[k++] = Call(address(safe), 0, abi.encodeCall(ISafe.swapOwner, (prev, list[i], news[j])));
                list[i] = news[j];
            }
        }
        assertEq(k, olds.length, "every replaced address must be an owner");
    }

    function concat(Call[] memory a, Call[] memory b) internal pure returns (Call[] memory c) {
        c = new Call[](a.length + b.length);
        for (uint256 i; i < a.length; ++i) c[i] = a[i];
        for (uint256 i; i < b.length; ++i) c[a.length + i] = b[i];
    }

    function adminTx(ISafe safe, Call[] memory calls) internal view returns (SafeTx memory) {
        return SafeTx(Canonical.MULTI_SEND_CALL_ONLY, 0, multiSendData(calls), DELEGATECALL, 0, safe.nonce());
    }

    /// Signatures by `pks`, sorted by signer address (Safe requires strictly increasing owners).
    function signSorted(uint256[] memory keys, bytes32 h) internal pure returns (bytes memory sigs) {
        uint256[] memory s = new uint256[](keys.length);
        for (uint256 i; i < keys.length; ++i) s[i] = keys[i];
        for (uint256 i = 1; i < s.length; ++i) {
            for (uint256 j = i; j > 0 && vm.addr(s[j - 1]) > vm.addr(s[j]); --j) (s[j - 1], s[j]) = (s[j], s[j - 1]);
        }
        for (uint256 i; i < s.length; ++i) sigs = abi.encodePacked(sigs, sign(s[i], h));
    }

    function freshKeys(string memory label, uint256 n) internal returns (Key[] memory ks) {
        ks = new Key[](n);
        for (uint256 i; i < n; ++i) ks[i] = key(string.concat(label, vm.toString(i)));
    }

    function addrs(Key[] memory ks) internal pure returns (address[] memory a) {
        a = new address[](ks.length);
        for (uint256 i; i < ks.length; ++i) a[i] = ks[i].addr;
    }

    function pks(Key[] memory ks) internal pure returns (uint256[] memory p) {
        p = new uint256[](ks.length);
        for (uint256 i; i < ks.length; ++i) p[i] = ks[i].pk;
    }

    /// Admin batch signed by `signers`, each replaced by the matching `fresh` key in the same transaction.
    function execAdminRotating(ISafe safe, Call[] memory calls, Key[] memory signers, Key[] memory fresh) internal returns (bool) {
        SafeTx memory t = adminTx(safe, concat(calls, rotationCalls(safe, addrs(signers), addrs(fresh))));
        return submit(safe, t, signSorted(pks(signers), hashOf(safe, t)));
    }

    function adminKeysAsKeys() internal view returns (Key[] memory ks) {
        ks = new Key[](admins.length);
        for (uint256 i; i < admins.length; ++i) ks[i] = Key(admins[i], adminKeys[i]);
    }

    function slice(Key[] memory ks, uint256[] memory idx) internal pure returns (Key[] memory out) {
        out = new Key[](idx.length);
        for (uint256 i; i < idx.length; ++i) out[i] = ks[idx[i]];
    }

    /// Never assigned: Roles V2.1 rejects the sender as a non-module before checking membership.
    function assertNotMember(address who) internal {
        vm.prank(who);
        vm.expectRevert(abi.encodeWithSelector(IRoles.NotAuthorized.selector, who));
        roles.execTransactionWithRole(address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1)), CALL, ROLE, true);
    }

    // ---------------------------------------------------------------- tests

    /// Bootstrap of a new Treasury: the configuration batch (enable Roles, assign the role, scope the policy) also
    /// replaces both signing admins. The non-signing admin keeps its position; the operator path then works.
    function test_bootstrapConfigurationReplacesSigningAdmins() public {
        Key[] memory a = freshKeys("boot-admin", 3);
        ISafe t2 = deploySafe(addrs(a), 2, Canonical.COMPATIBILITY_FALLBACK_HANDLER);
        IRoles r2 = deployRoles(address(t2));
        Key memory k0 = key("boot-K0");
        ISafe o2 = deploySafe(_one(k0.addr), 1, address(0));
        token.mint(address(t2), 1_000e18);

        Call[] memory cfg = new Call[](4);
        cfg[0] = Call(address(t2), 0, abi.encodeCall(ISafe.enableModule, (address(r2))));
        cfg[1] = Call(address(r2), 0, abi.encodeCall(IRoles.assignRoles, (address(o2), _b32(ROLE), _bool(true))));
        cfg[2] = Call(address(r2), 0, abi.encodeCall(IRoles.scopeTarget, (ROLE, address(token))));
        cfg[3] = Call(
            address(r2),
            0,
            abi.encodeCall(IRoles.scopeFunction, (ROLE, address(token), MockERC20.transfer.selector, addressAndCap(counterparty, LIMIT), ExecutionOptions.None))
        );
        uint256[] memory idx = new uint256[](2);
        (idx[0], idx[1]) = (0, 1);
        Key[] memory fresh = freshKeys("boot-new", 2);
        assertTrue(execAdminRotating(t2, cfg, slice(a, idx), fresh), "config + rotation");

        address[] memory owners = t2.getOwners();
        assertEq(owners.length, 3);
        assertEq(owners[0], fresh[0].addr, "signer 0 replaced in place");
        assertEq(owners[1], fresh[1].addr, "signer 1 replaced in place");
        assertEq(owners[2], a[2].addr, "non-signer untouched");
        assertEq(t2.getThreshold(), 2, "threshold unchanged");
        assertEq(t2.nonce(), 1, "one admin transaction");
        assertTrue(t2.isModuleEnabled(address(r2)), "Roles enabled");
        assertFalse(t2.isOwner(a[0].addr) || t2.isOwner(a[1].addr), "signers replaced");

        // the replaced signers can no longer authorize anything
        SafeTx memory next = adminTx(t2, single(Call(address(r2), 0, abi.encodeCall(IRoles.assignRoles, (attacker, _b32(ROLE), _bool(true))))));
        uint256[] memory oldPks = new uint256[](2);
        (oldPks[0], oldPks[1]) = (a[0].pk, a[1].pk);
        bytes memory oldSigs = signSorted(oldPks, hashOf(t2, next));
        vm.expectRevert(GS026);
        submit(t2, next, oldSigs);

        // the operator path works through the new configuration (one financial call + operator rotation)
        (treasury, roles, operatorSafe) = (t2, r2, o2);
        Key memory k1 = key("boot-K1");
        assertTrue(execOperator(batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 10e18))), rotation(k0.addr, k1.addr)), k0.pk));
        assertEq(token.balanceOf(counterparty), 10e18);
        assertSoleOwner(k1.addr);
    }

    /// Thresholds 1-of-1 … 4-of-7 with signers at the head, the tail and adjacent positions of the owner list.
    function test_thresholdsAndLinkedListPositions() public {
        uint256[2][5] memory shapes = [[uint256(1), 1], [uint256(2), 3], [uint256(3), 5], [uint256(4), 7], [uint256(5), 5]];
        for (uint256 s; s < shapes.length; ++s) {
            (uint256 threshold, uint256 n) = (shapes[s][0], shapes[s][1]);
            string memory tag = string.concat("shape", vm.toString(s), "-");
            Key[] memory o = freshKeys(string.concat(tag, "owner"), n);
            ISafe safe = deploySafe(addrs(o), threshold, Canonical.COMPATIBILITY_FALLBACK_HANDLER);

            // signers: tail, head, then neighbours of the head (adjacent swaps chain through replaced predecessors)
            uint256[] memory idx = new uint256[](threshold);
            idx[0] = n - 1;
            for (uint256 i = 1; i < threshold; ++i) idx[i] = i - 1;
            Key[] memory signers = slice(o, idx);
            Key[] memory fresh = freshKeys(string.concat(tag, "new"), threshold);
            assertTrue(execAdminRotating(safe, new Call[](0), signers, fresh), "rotation-only admin tx");

            address[] memory after_ = safe.getOwners();
            assertEq(after_.length, n, "owner count");
            assertEq(safe.getThreshold(), threshold, "threshold");
            for (uint256 i; i < n; ++i) {
                address expected = o[i].addr;
                for (uint256 j; j < threshold; ++j) if (idx[j] == i) expected = fresh[j].addr;
                assertEq(after_[i], expected, "position preserved");
            }
            for (uint256 j; j < threshold; ++j) assertFalse(safe.isOwner(signers[j].addr), "signer replaced");
        }
    }

    /// Three administrative operations in a row; each is signed by owners installed by the previous one and replaces them.
    function test_consecutiveAdminOperationsEachReplaceTheirSigners() public {
        Key[] memory current = adminKeysAsKeys();
        uint256[] memory idx = new uint256[](2);
        (idx[0], idx[1]) = (0, 1);
        bytes memory previousSigs;
        SafeTx memory previousTx;
        for (uint256 round; round < 3; ++round) {
            Key[] memory signers = slice(current, idx);
            Key[] memory fresh = freshKeys(string.concat("round", vm.toString(round), "-"), 2);
            address member = makeAddr(string.concat("member", vm.toString(round)));
            Call[] memory calls = single(Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (member, _b32(ROLE), _bool(true)))));
            SafeTx memory t = adminTx(treasury, concat(calls, rotationCalls(treasury, addrs(signers), addrs(fresh))));
            bytes memory sigs = signSorted(pks(signers), hashOf(treasury, t));
            assertTrue(submit(treasury, t, sigs));
            (current[0], current[1]) = (fresh[0], fresh[1]);
            for (uint256 j; j < 2; ++j) assertFalse(treasury.isOwner(signers[j].addr));
            if (round > 0) {
                vm.expectRevert(); // previous round's signed transaction: nonce consumed, signers no longer owners
                submit(treasury, previousTx, previousSigs);
            }
            (previousTx, previousSigs) = (t, sigs);
        }
        assertEq(treasury.getThreshold(), 2);
        assertEq(treasury.getOwners().length, 3);
        assertTrue(treasury.isOwner(admins[2]), "non-signer untouched");
    }

    /// A rotation that cannot execute reverts the whole batch, administrative calls included: nothing changes and the
    /// nonce is not consumed. The disclosed signatures stay valid until a rotation-only transaction at the same nonce
    /// (signed again by the same, already exposed, owners) supersedes them.
    function test_failedRotationRevertsWholeBatch_thenSupersede() public {
        Key[] memory signers = new Key[](2);
        (signers[0], signers[1]) = (Key(admins[0], adminKeys[0]), Key(admins[1], adminKeys[1]));
        Key[] memory fresh = freshKeys("fail-new", 2);
        address member = makeAddr("fail-member");
        Call[] memory calls = single(Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (member, _b32(ROLE), _bool(true)))));
        uint256 nonceBefore = treasury.nonce();

        // (a) wrong predecessor: SENTINEL for the second owner -> GS205 inside -> GS013
        Call[] memory bad = rotationCalls(treasury, addrs(signers), addrs(fresh));
        bad[1] = Call(address(treasury), 0, abi.encodeCall(ISafe.swapOwner, (Canonical.SENTINEL, admins[1], fresh[1].addr)));
        SafeTx memory t = adminTx(treasury, concat(calls, bad));
        bytes memory sigs = signSorted(pks(signers), hashOf(treasury, t));
        vm.expectRevert(GS013);
        submit(treasury, t, sigs);

        // (b) new owner already an owner -> GS204 inside -> GS013
        Call[] memory dup = rotationCalls(treasury, addrs(signers), addrs(fresh));
        dup[1] = Call(address(treasury), 0, abi.encodeCall(ISafe.swapOwner, (fresh[0].addr, admins[1], admins[2])));
        SafeTx memory t2 = adminTx(treasury, concat(calls, dup));
        bytes memory sigs2 = signSorted(pks(signers), hashOf(treasury, t2));
        vm.expectRevert(GS013);
        submit(treasury, t2, sigs2);

        assertEq(treasury.nonce(), nonceBefore, "nonce not consumed");
        assertTreasuryUnchanged();
        assertNotMember(member);

        // a valid admin transaction signed at that nonce stays live (here: the correct rotation-only supersedes it)
        assertTrue(execAdminRotating(treasury, new Call[](0), signers, fresh), "rotation-only at the same nonce");
        assertEq(treasury.nonce(), nonceBefore + 1);
        vm.expectRevert(); // the disclosed (failed) transaction can never execute now
        submit(treasury, t, sigs);
        assertNotMember(member);
    }

    /// Existing Treasury with a position and a configured policy; one owner that does not sign is also exposed and is
    /// replaced too. Address, threshold, balances, module and Roles policy are untouched; the operator keeps working.
    function test_existingTreasury_partialExposure_allOwnersReplaced_positionsAndPolicyPreserved() public {
        address treasuryBefore = address(treasury);
        uint256 balanceBefore = token.balanceOf(address(treasury));
        Key[] memory all = adminKeysAsKeys();
        Key[] memory signers = new Key[](2);
        (signers[0], signers[1]) = (all[0], all[1]);
        Key[] memory fresh = freshKeys("existing-new", 3);

        SafeTx memory t = adminTx(treasury, rotationCalls(treasury, addrs(all), addrs(fresh))); // 3 replaced, 2 sign
        assertTrue(submit(treasury, t, signSorted(pks(signers), hashOf(treasury, t))));

        assertEq(address(treasury), treasuryBefore);
        assertEq(token.balanceOf(address(treasury)), balanceBefore, "position untouched");
        assertEq(treasury.getThreshold(), 2);
        for (uint256 i; i < 3; ++i) {
            assertFalse(treasury.isOwner(admins[i]), "every exposed owner replaced");
            assertTrue(treasury.isOwner(fresh[i].addr));
        }
        assertTrue(treasury.isModuleEnabled(address(roles)));
        assertEq(roles.owner(), address(treasury));

        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        assertTrue(execOperator(batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 5e18))), rotation(k0.addr, k1.addr)), k0.pk));
        assertEq(token.balanceOf(counterparty), 5e18, "policy unchanged: operator still executes");
        assertTrue(policyStatus(address(token), 0, abi.encodeCall(MockERC20.transfer, (attacker, 1)), CALL) != Status.Ok, "policy unchanged: still rejects");
    }
}
