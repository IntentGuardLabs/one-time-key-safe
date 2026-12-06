// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Canonical} from "./Base.t.sol";
import {ISafe} from "./interfaces/ISafe.sol";
import {IRoles, Status, ExecutionOptions} from "./interfaces/IRoles.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";

/// Financial authorization is enforced entirely by Zodiac Roles. Each case is checked twice: the decoded Roles
/// decision (as the Operator Safe), and the full signed operator path (which must revert atomically, GS013).
contract AuthorizationTest is Base {
    Key internal k0;
    Key internal k1;

    function setUp() public override {
        super.setUp();
        k0 = key("K0");
        k1 = key("K1");
    }

    /// Full path: financial call + rotation, signed by K0. Must revert and leave everything unchanged.
    function assertRejected(address to, uint256 value, bytes memory data, uint8 op, Status expected) internal {
        assertEq(uint8(policyStatus(to, value, data, op)), uint8(expected), "Roles status");
        SafeTx memory t = batchTx(batch(financialWith(to, value, data, op, true), rotation(k0.addr, k1.addr)));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        uint256 bal = token.balanceOf(address(treasury));
        vm.expectRevert(GS013);
        submit(operatorSafe, t, sig);
        assertSoleOwner(k0.addr);
        assertEq(token.balanceOf(address(treasury)), bal);
        assertTreasuryUnchanged();
    }

    function test_unauthorizedDestinationRejected() public {
        MockERC20 other = new MockERC20("Other", "OTH");
        other.mint(address(treasury), 1e18);
        assertRejected(
            address(other), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), CALL, Status.TargetAddressNotAllowed
        );
    }

    function test_unauthorizedSelectorRejected() public {
        assertRejected(
            address(token),
            0,
            abi.encodeCall(MockERC20.transferFrom, (address(treasury), counterparty, 1e18)),
            CALL,
            Status.FunctionNotAllowed
        );
        assertRejected(address(token), 0, abi.encodeCall(MockERC20.mint, (attacker, 1e18)), CALL, Status.FunctionNotAllowed);
    }

    function test_unauthorizedRecipientRejected() public {
        assertRejected(
            address(token), 0, abi.encodeCall(MockERC20.transfer, (attacker, 1e18)), CALL, Status.ParameterNotAllowed
        );
    }

    function test_amountAboveCapRejected() public {
        assertRejected(
            address(token),
            0,
            abi.encodeCall(MockERC20.transfer, (counterparty, LIMIT + 1)),
            CALL,
            Status.ParameterGreaterThanAllowed
        );
    }

    function test_unauthorizedApprovalRejected() public {
        // wrong spender
        assertRejected(address(token), 0, abi.encodeCall(MockERC20.approve, (attacker, 1e18)), CALL, Status.ParameterNotAllowed);
        // unlimited amount to the right spender
        assertRejected(
            address(token),
            0,
            abi.encodeCall(MockERC20.approve, (vault, type(uint256).max)),
            CALL,
            Status.ParameterGreaterThanAllowed
        );
    }

    function test_delegateCallAndValueRejected() public {
        assertRejected(
            address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), DELEGATECALL, Status.DelegateCallNotAllowed
        );
        vm.deal(address(treasury), 1 ether);
        assertRejected(address(token), 1, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), CALL, Status.SendNotAllowed);
    }

    /// Through Roles: the Treasury Safe and Roles itself are not targets of the policy.
    function test_modifyZodiacPermissionsThroughRolesRejected() public {
        assertRejected(
            address(roles), 0, abi.encodeCall(IRoles.allowTarget, (ROLE, attacker, ExecutionOptions.Both)), CALL, Status.TargetAddressNotAllowed
        );
        assertRejected(
            address(roles),
            0,
            abi.encodeCall(IRoles.assignRoles, (attacker, _b32(ROLE), _bool(true))),
            CALL,
            Status.TargetAddressNotAllowed
        );
    }

    function test_modifyTreasuryOwnersThroughRolesRejected() public {
        assertRejected(
            address(treasury), 0, abi.encodeCall(ISafe.addOwnerWithThreshold, (attacker, 1)), CALL, Status.TargetAddressNotAllowed
        );
        assertRejected(
            address(treasury), 0, abi.encodeCall(ISafe.changeThreshold, (1)), CALL, Status.TargetAddressNotAllowed
        );
    }

    function test_enableTreasuryModuleThroughRolesRejected() public {
        assertRejected(address(treasury), 0, abi.encodeCall(ISafe.enableModule, (attacker)), CALL, Status.TargetAddressNotAllowed);
        assertRejected(address(treasury), 0, abi.encodeCall(ISafe.setGuard, (attacker)), CALL, Status.TargetAddressNotAllowed);
    }

    /// Directly (not through Roles): the Operator Safe is neither a Treasury owner/module nor the Roles owner.
    function test_directAdministrativeCallsRejected() public {
        Call[] memory direct = new Call[](4);
        direct[0] = Call(address(roles), 0, abi.encodeCall(IRoles.allowTarget, (ROLE, attacker, ExecutionOptions.Both)));
        direct[1] = Call(address(treasury), 0, abi.encodeCall(ISafe.addOwnerWithThreshold, (attacker, 1)));
        direct[2] = Call(address(treasury), 0, abi.encodeCall(ISafe.enableModule, (attacker)));
        direct[3] = Call(
            address(treasury),
            0,
            abi.encodeCall(ISafe.execTransactionFromModule, (address(token), 0, abi.encodeCall(MockERC20.transfer, (attacker, 1e18)), CALL))
        );
        bytes4[4] memory expected = [
            IRoles.OwnableUnauthorizedAccount.selector, bytes4(0x08c379a0), bytes4(0x08c379a0), bytes4(0x08c379a0)
        ];
        for (uint256 i; i < direct.length; ++i) {
            // as the Operator Safe itself
            vm.prank(address(operatorSafe));
            (bool ok, bytes memory err) = direct[i].to.call(direct[i].data);
            assertFalse(ok, "direct admin call must fail");
            assertEq(bytes4(err), expected[i]);
            // and through the signed operator path
            SafeTx memory t = batchTx(batch(direct[i], rotation(k0.addr, k1.addr)));
            bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
            vm.expectRevert(GS013);
            submit(operatorSafe, t, sig);
        }
        assertTreasuryUnchanged();
        assertSoleOwner(k0.addr);
    }

    function test_retiredSignerCannotExecute() public {
        assertTrue(execOperator(single(rotation(k0.addr, k1.addr)), k0.pk));
        SafeTx memory t = batchTx(single(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)))));
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        vm.expectRevert(abi.encodeWithSignature("Error(string)", "GS026")); // invalid owner
        submit(operatorSafe, t, sig);
    }

    function test_previousSignatureCannotBeReplayed() public {
        SafeTx memory t = batchTx(
            batch(financial(address(token), abi.encodeCall(MockERC20.transfer, (counterparty, 1e18))), rotation(k0.addr, k1.addr))
        );
        bytes memory sig = sign(k0.pk, hashOf(operatorSafe, t));
        assertTrue(submit(operatorSafe, t, sig));
        // same bytes again: the nonce moved, so the hash differs and the signature recovers to a non-owner
        vm.expectRevert(GS026);
        submit(operatorSafe, t, sig);
        // nor on another chain (the EIP-712 domain includes the chain id)
        vm.chainId(10);
        t.nonce = operatorSafe.nonce();
        vm.expectRevert(GS026);
        submit(operatorSafe, t, sig);
        assertEq(token.balanceOf(counterparty), 1e18);
    }

    /// Roles' membership is keyed on the persistent Operator Safe address, never on an ephemeral key.
    function test_ephemeralKeyIsNotARoleMember() public {
        vm.prank(k0.addr);
        vm.expectRevert(abi.encodeWithSelector(IRoles.NotAuthorized.selector, k0.addr));
        roles.execTransactionWithRole(address(token), 0, abi.encodeCall(MockERC20.transfer, (counterparty, 1e18)), CALL, ROLE, true);
    }
}
