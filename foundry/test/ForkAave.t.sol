// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Base, Canonical} from "./Base.t.sol";
import {IRoles, ConditionFlat, ParameterType, Operator, ExecutionOptions, Status} from "./interfaces/IRoles.sol";

interface IERC20 {
    function balanceOf(address) external view returns (uint256);
    function approve(address, uint256) external returns (bool);
    function allowance(address, address) external view returns (uint256);
}

interface IAavePool {
    function supply(address asset, uint256 amount, address onBehalfOf, uint16 referralCode) external;
    function withdraw(address asset, uint256 amount, address to) external returns (uint256);
    function borrow(address asset, uint256 amount, uint256 interestRateMode, uint16 referralCode, address onBehalfOf)
        external;
    function getUserAccountData(address user)
        external
        view
        returns (uint256, uint256 totalDebtBase, uint256, uint256, uint256, uint256 healthFactor);
}

/// Ethereum mainnet fork: a Treasury Safe holding wstETH operates an Aave V3 position through Zodiac Roles,
/// with the Operator Safe key rotating K0 -> K1 -> K2 -> K3. Skips without MAINNET_RPC_URL / WEB3_INFURA_PROJECT_ID.
contract ForkAaveTest is Base {
    uint256 internal constant FORK_BLOCK = 26_560_184; // same block as research/01-key-exposure-baseline
    IAavePool internal constant POOL = IAavePool(0x87870Bca3F3fD6335C3F4ce8392D69350B4fA4E2);
    address internal constant WSTETH = 0x7f39C581F595B53c5cb19bD0b3f8dA6c935E2Ca0;
    address internal constant A_WSTETH = 0x0B925eD163218f6662a35e0f0371Ac234f9E9371;
    address internal constant WETH = 0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2;
    uint256 internal constant APPROVAL_CAP = 100e18;

    function setUp() public override {
        string memory url = vm.envOr("MAINNET_RPC_URL", string(""));
        if (bytes(url).length == 0) {
            string memory id = vm.envOr("WEB3_INFURA_PROJECT_ID", string(""));
            if (bytes(id).length != 0) url = string.concat("https://mainnet.infura.io/v3/", id);
        }
        if (bytes(url).length == 0) {
            vm.skip(true);
            return;
        }
        vm.createSelectFork(url, FORK_BLOCK);
        canonical(false); // live mainnet code must equal the verified snapshot
        deployCore();
        configureAavePolicy();
        deal(WSTETH, address(treasury), 100e18);
    }

    function configureAavePolicy() internal {
        Call[] memory cfg = new Call[](6);
        cfg[0] = Call(address(roles), 0, abi.encodeCall(IRoles.scopeTarget, (ROLE, WSTETH)));
        cfg[1] = Call(
            address(roles),
            0,
            abi.encodeCall(
                IRoles.scopeFunction, (ROLE, WSTETH, IERC20.approve.selector, addressAndCap(address(POOL), APPROVAL_CAP), ExecutionOptions.None)
            )
        );
        cfg[2] = Call(address(roles), 0, abi.encodeCall(IRoles.scopeTarget, (ROLE, address(POOL))));
        // supply(asset == wstETH, amount, onBehalfOf == avatar, referralCode)
        cfg[3] = scope(IAavePool.supply.selector, conditions(WSTETH, 4, 2));
        // withdraw(asset == wstETH, amount, to == avatar)
        cfg[4] = scope(IAavePool.withdraw.selector, conditions(WSTETH, 3, 2));
        // borrow(asset == WETH, amount, rateMode, referralCode, onBehalfOf == avatar)
        cfg[5] = scope(IAavePool.borrow.selector, conditions(WETH, 5, 4));
        execTreasury(cfg);
    }

    function scope(bytes4 selector, ConditionFlat[] memory c) internal view returns (Call memory) {
        return Call(
            address(roles), 0, abi.encodeCall(IRoles.scopeFunction, (ROLE, address(POOL), selector, c, ExecutionOptions.None))
        );
    }

    /// Calldata of `n` static params: param 0 == asset, param `avatarAt` == avatar, the others unconstrained.
    function conditions(address asset, uint256 n, uint256 avatarAt) internal pure returns (ConditionFlat[] memory c) {
        c = new ConditionFlat[](n + 1);
        c[0] = ConditionFlat(0, ParameterType.Calldata, Operator.Matches, "");
        for (uint256 i; i < n; ++i) {
            if (i == 0) c[1] = ConditionFlat(0, ParameterType.Static, Operator.EqualTo, abi.encode(asset));
            else if (i == avatarAt) c[i + 1] = ConditionFlat(0, ParameterType.Static, Operator.EqualToAvatar, "");
            else c[i + 1] = ConditionFlat(0, ParameterType.Static, Operator.Pass, "");
        }
    }

    function test_fork_aaveLifecycleWithRotation() public {
        Key memory k0 = key("K0");
        Key memory k1 = key("K1");
        Key memory k2 = key("K2");
        Key memory k3 = key("K3");
        address t = address(treasury);

        // K0: approve + supply 60 wstETH, rotate to K1
        Call[] memory c = new Call[](3);
        c[0] = financial(WSTETH, abi.encodeCall(IERC20.approve, (address(POOL), 60e18)));
        c[1] = financial(address(POOL), abi.encodeCall(IAavePool.supply, (WSTETH, 60e18, t, 0)));
        c[2] = rotation(k0.addr, k1.addr);
        assertTrue(execOperator(c, k0.pk));
        assertSoleOwner(k1.addr);
        assertApproxEqAbs(IERC20(A_WSTETH).balanceOf(t), 60e18, 2, "aToken accrues to the Treasury");
        assertEq(IERC20(WSTETH).balanceOf(t), 40e18);

        // K1: withdraw 20 wstETH back to the Treasury, rotate to K2
        assertTrue(
            execOperator(
                batch(financial(address(POOL), abi.encodeCall(IAavePool.withdraw, (WSTETH, 20e18, t))), rotation(k1.addr, k2.addr)),
                k1.pk
            )
        );
        assertSoleOwner(k2.addr);
        assertApproxEqAbs(IERC20(A_WSTETH).balanceOf(t), 40e18, 2);
        assertEq(IERC20(WSTETH).balanceOf(t), 60e18);

        // K2: borrow 1 WETH against the position (debt is the Treasury's), rotate to K3
        assertTrue(
            execOperator(
                batch(financial(address(POOL), abi.encodeCall(IAavePool.borrow, (WETH, 1e18, 2, 0, t))), rotation(k2.addr, k3.addr)),
                k2.pk
            )
        );
        assertSoleOwner(k3.addr);
        assertEq(IERC20(WETH).balanceOf(t), 1e18);
        (, uint256 debt,,,, uint256 hf) = POOL.getUserAccountData(t);
        assertGt(debt, 0);
        assertGt(hf, 1e18);

        // The position never moved: everything is on the Treasury address; the Operator Safe holds nothing.
        assertEq(IERC20(A_WSTETH).balanceOf(address(operatorSafe)), 0);
        (, uint256 opDebt,,,,) = POOL.getUserAccountData(address(operatorSafe));
        assertEq(opDebt, 0);
        assertTreasuryUnchanged();

        // Retired keys cannot authorize anything.
        Key[3] memory retired = [k0, k1, k2];
        for (uint256 i; i < 3; ++i) {
            SafeTx memory s = batchTx(single(financial(address(POOL), abi.encodeCall(IAavePool.withdraw, (WSTETH, 1e18, t)))));
            bytes memory sig = sign(retired[i].pk, hashOf(operatorSafe, s));
            vm.expectRevert(GS026);
            submit(operatorSafe, s, sig);
        }
    }

    function test_fork_policyRejectsValueExtraction() public {
        address t = address(treasury);
        // supply on behalf of someone else
        assertEq(
            uint8(policyStatus(address(POOL), 0, abi.encodeCall(IAavePool.supply, (WSTETH, 1e18, attacker, 0)), CALL)),
            uint8(Status.ParameterNotAllowed)
        );
        // withdraw to someone else
        assertEq(
            uint8(policyStatus(address(POOL), 0, abi.encodeCall(IAavePool.withdraw, (WSTETH, 1e18, attacker)), CALL)),
            uint8(Status.ParameterNotAllowed)
        );
        // borrow on someone else's credit delegation / to another account
        assertEq(
            uint8(policyStatus(address(POOL), 0, abi.encodeCall(IAavePool.borrow, (WETH, 1e18, 2, 0, attacker)), CALL)),
            uint8(Status.ParameterNotAllowed)
        );
        // unlimited approval
        assertEq(
            uint8(policyStatus(WSTETH, 0, abi.encodeCall(IERC20.approve, (address(POOL), type(uint256).max)), CALL)),
            uint8(Status.ParameterGreaterThanAllowed)
        );
        // approval to anyone but the Pool
        assertEq(
            uint8(policyStatus(WSTETH, 0, abi.encodeCall(IERC20.approve, (attacker, 1e18)), CALL)),
            uint8(Status.ParameterNotAllowed)
        );
        // a different asset
        assertEq(
            uint8(policyStatus(address(POOL), 0, abi.encodeCall(IAavePool.withdraw, (WETH, 1e18, t)), CALL)),
            uint8(Status.ParameterNotAllowed)
        );
    }
}
