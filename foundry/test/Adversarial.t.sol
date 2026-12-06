// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Canonical} from "./Base.t.sol";
import {ISafe, ICompatibilityFallbackHandler} from "./interfaces/ISafe.sol";
import {IRoles, Status} from "./interfaces/IRoles.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";

/// Arbitrary code an attacker could make the Operator Safe delegatecall into (TEST ONLY).
contract OperatorSafeTakeover {
    /// Runs in the Operator Safe's context: try to reach Treasury assets every way an operator could.
    function drain(address roles, address treasury, address token, address to, bytes32 role) external returns (bool) {
        // 1) through Roles, outside the policy
        try IRoles(roles).execTransactionWithRole(token, 0, abi.encodeCall(MockERC20.transfer, (to, 1e18)), 0, role, true) {
            return true;
        } catch {}
        // 2) directly on the Treasury Safe as if it were a module
        try ISafe(treasury).execTransactionFromModule(token, 0, abi.encodeCall(MockERC20.transfer, (to, 1e18)), 0) returns (bool ok) {
            if (ok) return true;
        } catch {}
        return false;
    }
}

/// Limitations of SDK-enforced rotation, demonstrated rather than hidden. In every case the Treasury's exposure is
/// bounded by the Zodiac policy, and the Treasury admins can cut the Operator Safe off without its cooperation.
contract AdversarialTest is Base {
    Key internal k0;
    Key internal k1;

    function setUp() public override {
        super.setUp();
        k0 = key("K0");
        k1 = key("K1");
    }

    /// LIMITATION: rotation is SDK-enforced. The active key can sign a batch without swapOwner and stay owner.
    function test_activeOperatorCanBypassRotation() public {
        assertTrue(execOperator(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)))), k0.pk));
        assertSoleOwner(k0.addr); // still authorized, now exposed
        assertTrue(execOperator(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)))), k0.pk));
        assertEq(token.balanceOf(counterparty), 2e18);
    }

    /// LIMITATION: the active key chooses its successor. A compromised active key can hand the Operator Safe to an
    /// attacker key (or add owners). The attacker inherits exactly the Zodiac policy and nothing more.
    function test_activeOperatorCanReplaceItsOwnOwner_butNotExpandPermissions() public {
        Key memory evil = key("evil");
        Call[] memory takeover = new Call[](3);
        takeover[0] = rotation(k0.addr, evil.addr);
        takeover[1] = Call(address(operatorSafe), 0, abi.encodeCall(ISafe.addOwnerWithThreshold, (attacker, 1)));
        takeover[2] = Call(address(operatorSafe), 0, abi.encodeCall(ISafe.enableModule, (attacker)));
        assertTrue(execOperator(takeover, k0.pk));
        assertTrue(operatorSafe.isOwner(evil.addr) && operatorSafe.isOwner(attacker));

        // In-policy actions remain possible (that is the residual risk the policy must bound)...
        assertTrue(execOperator(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)))), evil.pk));
        // ...but nothing outside it, whichever way the attacker drives the Operator Safe.
        SafeTx memory t = batchTx(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (attacker, 1e18)))));
        bytes memory sig = sign(evil.pk, hashOf(operatorSafe, t));
        vm.expectRevert(GS013);
        submit(operatorSafe, t, sig);
        // via the attacker-enabled module on the Operator Safe
        vm.prank(attacker);
        bool ok = operatorSafe.execTransactionFromModule(
            address(roles),
            0,
            abi.encodeCall(
                IRoles.execTransactionWithRole,
                (address(token), 0, abi.encodeCall(MockERC20.transfer, (attacker, 1e18)), CALL, ROLE, true)
            ),
            CALL
        );
        assertFalse(ok);
        assertEq(token.balanceOf(attacker), 0);
        assertTreasuryUnchanged();
    }

    /// Even arbitrary code delegatecalled into the Operator Safe acts only as a Roles member.
    function test_arbitraryDelegatecallFromOperatorSafeIsStillBounded() public {
        OperatorSafeTakeover takeover = new OperatorSafeTakeover();
        bytes memory data = abi.encodeCall(
            OperatorSafeTakeover.drain, (address(roles), address(treasury), address(token), attacker, ROLE)
        );
        SafeTx memory t = SafeTx(address(takeover), 0, data, DELEGATECALL, 0, operatorSafe.nonce());
        assertTrue(submit(operatorSafe, t, sign(k0.pk, hashOf(operatorSafe, t))), "the owner may delegatecall anything");
        assertEq(token.balanceOf(attacker), 0, "but cannot reach Treasury assets outside the policy");
        assertTreasuryUnchanged();
    }

    /// Roles also accepts module transactions *signed* by a member (EIP-712 / EIP-1271 signature appended to
    /// calldata, relayed by anyone). For a Safe member the EIP-1271 check is answered by its fallback handler.
    /// With CompatibilityFallbackHandler installed, the current key can authorize Roles calls WITHOUT an Operator
    /// Safe transaction, hence without rotation. With no fallback handler, the path is closed. The SDK deploys the
    /// Operator Safe without a fallback handler and verifies it stays that way.
    function test_fallbackHandlerOpensSignedModuleTxPath() public {
        Key memory kb = key("KB");
        ISafe withHandler = deploySafe(_one(kb.addr), 1, Canonical.COMPATIBILITY_FALLBACK_HANDLER);
        execTreasury(single(Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(withHandler), _b32(ROLE), _bool(true))))));

        bytes memory payload = abi.encodeCall(
            IRoles.execTransactionWithRole,
            (address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 7e18)), CALL, ROLE, true)
        );
        uint256 nonceBefore = withHandler.nonce();
        (bool ok,) = address(roles).call(signedModuleTx(withHandler, kb.pk, payload));
        assertTrue(ok, "relayed by anyone, authorized by the member's EIP-1271 answer");
        assertEq(token.balanceOf(counterparty), 7e18);
        assertEq(withHandler.nonce(), nonceBefore, "no Safe transaction, so no rotation happened");

        // The architecture's Operator Safe (no fallback handler): same construction is rejected.
        bytes memory forged = signedModuleTx(operatorSafe, k0.pk, payload);
        (ok,) = address(roles).call(forged);
        assertFalse(ok, "closed without a fallback handler");
        assertEq(token.balanceOf(counterparty), 7e18);
    }

    function signedModuleTx(ISafe member, uint256 ownerPk, bytes memory payload) internal returns (bytes memory) {
        bytes32 salt = keccak256("salt");
        bytes32 txHash = roles.moduleTxHash(payload, salt);
        // Safe message hash as CompatibilityFallbackHandler computes it (computed against the handler-equipped
        // Safe; for a Safe without handler we build it the same way, it is rejected regardless).
        bytes32 msgHash = keccak256(
            abi.encodePacked(
                bytes1(0x19),
                bytes1(0x01),
                member.domainSeparator(),
                keccak256(abi.encode(keccak256("SafeMessage(bytes message)"), keccak256(abi.encode(txHash))))
            )
        );
        if (vm.load(address(member), keccak256("fallback_manager.handler.address")) != bytes32(0)) {
            assertEq(
                msgHash,
                ICompatibilityFallbackHandler(address(member)).getMessageHashForSafe(address(member), abi.encode(txHash)),
                "message hash construction"
            );
        }
        bytes memory sig1271 = sign(ownerPk, msgHash);
        return abi.encodePacked(
            payload, sig1271, salt, bytes32(uint256(uint160(address(member)))), bytes32(payload.length), uint8(0)
        );
    }

    /// Direct EOA signatures on module transactions do nothing: the ephemeral key is not a Roles module.
    function test_eoaSignedModuleTxRejected() public {
        bytes memory payload = abi.encodeCall(
            IRoles.execTransactionWithRole,
            (address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), CALL, ROLE, true)
        );
        bytes32 salt = keccak256("salt");
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(k0.pk, roles.moduleTxHash(payload, salt));
        (bool ok,) = address(roles).call(abi.encodePacked(payload, salt, r, s, v));
        assertFalse(ok);
    }

    /// Treasury admins revoke the Operator Safe without any action (or signature) from the operator side.
    function test_treasuryAdminsRevokeOperatorIndependently() public {
        // simulate a compromised Operator Safe: attacker key installed
        Key memory evil = key("evil");
        assertTrue(execOperator(single(rotation(k0.addr, evil.addr)), k0.pk));

        execTreasury(
            single(Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(operatorSafe), _b32(ROLE), _bool(false)))))
        );
        vm.prank(address(operatorSafe));
        vm.expectRevert(IRoles.NoMembership.selector);
        roles.execTransactionWithRole(address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), CALL, ROLE, true);

        // and remove it as a Roles module entirely
        execTreasury(single(Call(address(roles), 0, abi.encodeCall(IRoles.disableModule, (Canonical.SENTINEL, address(operatorSafe))))));
        assertFalse(roles.isModuleEnabled(address(operatorSafe)));
        vm.prank(address(operatorSafe));
        vm.expectRevert(abi.encodeWithSelector(IRoles.NotAuthorized.selector, address(operatorSafe)));
        roles.execTransactionWithRole(address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), CALL, ROLE, true);
    }

    /// Recovery path for a lost or compromised operator: admins re-point the role to a fresh Operator Safe.
    /// The Treasury address, its assets and the policy are untouched; only membership changes.
    function test_treasuryAdminsReplaceOperatorSafe() public {
        Key memory fresh = key("fresh");
        ISafe replacement = deploySafe(_one(fresh.addr), 1, address(0));
        Call[] memory swap = new Call[](2);
        swap[0] = Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(operatorSafe), _b32(ROLE), _bool(false))));
        swap[1] = Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(replacement), _b32(ROLE), _bool(true))));
        execTreasury(swap);

        operatorSafe = replacement;
        assertTrue(execOperator(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)))), fresh.pk));
        assertEq(token.balanceOf(counterparty), 1e18);
    }
}
