// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import {Test, Vm} from "forge-std/Test.sol";
import {ISafe, ISafeProxyFactory, IMultiSend} from "./interfaces/ISafe.sol";
import {
    IRoles,
    IModuleProxyFactory,
    ConditionFlat,
    ParameterType,
    Operator,
    ExecutionOptions,
    Status
} from "./interfaces/IRoles.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";

/// Canonical addresses (Ethereum mainnet; identical bytecode is etched for local tests).
library Canonical {
    address internal constant SAFE_SINGLETON = 0x41675C099F32341bf84BFc5382aF534df5C7461a; // Safe v1.4.1
    address internal constant SAFE_PROXY_FACTORY = 0x4e1DCf7AD4e460CfD30791CCC4F9c8a4f820ec67;
    address internal constant MULTI_SEND_CALL_ONLY = 0x9641d764fc13c8B624c04430C7356C1C7C8102e2;
    address internal constant COMPATIBILITY_FALLBACK_HANDLER = 0xfd0732Dc9E303f09fCEf3a7388Ad10A83459Ec99;
    address internal constant SIMULATE_TX_ACCESSOR = 0x3d4BA2E0884aa488718476ca2FB8Efc291A46199;
    address internal constant ROLES_MASTERCOPY = 0x9646fDAD06d3e24444381f44362a3B0eB343D337; // Roles v2.1.0
    address internal constant ROLES_INTEGRITY = 0x6a6Af4b16458Bc39817e4019fB02BD3b26d41049;
    address internal constant ROLES_PACKER = 0x61C5B1bE435391fDd7BC6703F3740C0d11728a8C;
    address internal constant MODULE_PROXY_FACTORY = 0x000000000000aDdB49795b0f9bA5BC298cDda236;
    address internal constant ERC2470_SINGLETON_FACTORY = 0xce0042B868300000d44A59004Da54A005ffdcf9f; // Roles WriteOnce
    address internal constant SENTINEL = address(0x1);
}

/// Shared fixture: Treasury Safe (2-of-3 cold admins) -> Roles V2.1 (owned by Treasury) -> Operator Safe (1-of-1)
/// -> ephemeral EOA. Everything executes through canonical, unmodified bytecode.
abstract contract Base is Test {
    uint8 internal constant CALL = 0;
    uint8 internal constant DELEGATECALL = 1;
    bytes32 internal constant ROLE = bytes32("operator");
    uint256 internal constant LIMIT = 1_000e18;

    struct Call {
        address to;
        uint256 value;
        bytes data;
    }

    ISafe internal treasury;
    ISafe internal operatorSafe;
    IRoles internal roles;
    MockERC20 internal token;

    uint256[] internal adminKeys;
    address[] internal admins;

    address internal counterparty = makeAddr("counterparty"); // allow-listed recipient
    address internal vault = makeAddr("vault"); // allow-listed spender
    address internal attacker = makeAddr("attacker");

    uint256 internal saltNonce;

    // ---------------------------------------------------------------- setup

    function setUp() public virtual {
        canonical(true);
        deployCore();
        configureMockPolicy();
    }

    /// For each canonical contract in the snapshot: check the snapshot's hash, then either etch it (local) or
    /// require the live code to have the same hash (fork).
    function canonical(bool etch) internal {
        string memory json = vm.readFile("canonical/mainnet.json");
        address[10] memory expected = [
            Canonical.SAFE_SINGLETON,
            Canonical.SAFE_PROXY_FACTORY,
            Canonical.MULTI_SEND_CALL_ONLY,
            Canonical.COMPATIBILITY_FALLBACK_HANDLER,
            Canonical.SIMULATE_TX_ACCESSOR,
            Canonical.ROLES_MASTERCOPY,
            Canonical.ROLES_INTEGRITY,
            Canonical.ROLES_PACKER,
            Canonical.MODULE_PROXY_FACTORY,
            Canonical.ERC2470_SINGLETON_FACTORY
        ];
        for (uint256 i; i < expected.length; ++i) {
            string memory p = string.concat(".contracts[", vm.toString(i), "]");
            address a = vm.parseJsonAddress(json, string.concat(p, ".address"));
            bytes memory code = vm.parseJsonBytes(json, string.concat(p, ".code"));
            bytes32 codeHash = vm.parseJsonBytes32(json, string.concat(p, ".codeHash"));
            assertEq(a, expected[i], "snapshot order/address");
            assertEq(keccak256(code), codeHash, "snapshot code hash");
            if (etch) vm.etch(a, code);
            else assertEq(a.codehash, codeHash, "live code differs from the canonical snapshot");
        }
    }

    /// Treasury Safe (2-of-3), Roles (owned by the Treasury, enabled as its module), Operator Safe (1-of-1, K0,
    /// no fallback handler) as the sole member of ROLE. No permissions yet.
    function deployCore() internal {
        for (uint256 i; i < 3; ++i) {
            (address a, uint256 k) = makeAddrAndKey(string.concat("admin", vm.toString(i)));
            admins.push(a);
            adminKeys.push(k);
        }
        treasury = deploySafe(admins, 2, Canonical.COMPATIBILITY_FALLBACK_HANDLER);
        roles = deployRoles(address(treasury));
        operatorSafe = deploySafe(_one(key("K0").addr), 1, address(0)); // no fallback handler (see Adversarial)
        Call[] memory cfg = new Call[](2);
        cfg[0] = Call(address(treasury), 0, abi.encodeCall(ISafe.enableModule, (address(roles))));
        cfg[1] = Call(address(roles), 0, abi.encodeCall(IRoles.assignRoles, (address(operatorSafe), _b32(ROLE), _bool(true))));
        execTreasury(cfg);
    }

    /// Local policy: token.transfer(counterparty, <= LIMIT) and token.approve(vault, <= LIMIT). Nothing else.
    function configureMockPolicy() internal {
        token = new MockERC20("Mock USD", "mUSD");
        token.mint(address(treasury), 10_000e18);

        Call[] memory cfg = new Call[](3);
        cfg[0] = Call(address(roles), 0, abi.encodeCall(IRoles.scopeTarget, (ROLE, address(token))));
        cfg[1] = Call(
            address(roles),
            0,
            abi.encodeCall(
                IRoles.scopeFunction,
                (ROLE, address(token), MockERC20.transfer.selector, addressAndCap(counterparty, LIMIT), ExecutionOptions.None)
            )
        );
        cfg[2] = Call(
            address(roles),
            0,
            abi.encodeCall(
                IRoles.scopeFunction,
                (ROLE, address(token), MockERC20.approve.selector, addressAndCap(vault, LIMIT), ExecutionOptions.None)
            )
        );
        // Everything else is denied by default: nothing more is scoped.
        execTreasury(cfg);
    }

    // ---------------------------------------------------------------- policy helpers

    /// calldata matches (address == who, uint256 <= cap)
    function addressAndCap(address who, uint256 cap) internal pure returns (ConditionFlat[] memory c) {
        c = new ConditionFlat[](3);
        c[0] = ConditionFlat(0, ParameterType.Calldata, Operator.Matches, "");
        c[1] = ConditionFlat(0, ParameterType.Static, Operator.EqualTo, abi.encode(who));
        c[2] = ConditionFlat(0, ParameterType.Static, Operator.LessThan, abi.encode(cap + 1));
    }

    // ---------------------------------------------------------------- deployment helpers

    function deploySafe(address[] memory owners, uint256 threshold, address fallbackHandler) internal returns (ISafe) {
        bytes memory init = abi.encodeCall(
            ISafe.setup, (owners, threshold, address(0), "", fallbackHandler, address(0), 0, payable(address(0)))
        );
        return ISafe(
            ISafeProxyFactory(Canonical.SAFE_PROXY_FACTORY).createProxyWithNonce(
                Canonical.SAFE_SINGLETON, init, ++saltNonce
            )
        );
    }

    function deployRoles(address avatar) internal returns (IRoles) {
        bytes memory init = abi.encodeWithSignature("setUp(bytes)", abi.encode(avatar, avatar, avatar));
        return IRoles(
            IModuleProxyFactory(Canonical.MODULE_PROXY_FACTORY).deployModule(Canonical.ROLES_MASTERCOPY, init, ++saltNonce)
        );
    }

    // ---------------------------------------------------------------- keys

    struct Key {
        address addr;
        uint256 pk;
    }

    function key(string memory label) internal returns (Key memory k) {
        (k.addr, k.pk) = makeAddrAndKey(label);
    }

    // ---------------------------------------------------------------- execution helpers

    function pack(Call[] memory calls) internal pure returns (bytes memory txs) {
        for (uint256 i; i < calls.length; ++i) {
            txs = abi.encodePacked(txs, CALL, calls[i].to, calls[i].value, calls[i].data.length, calls[i].data);
        }
    }

    function multiSendData(Call[] memory calls) internal pure returns (bytes memory) {
        return abi.encodeCall(IMultiSend.multiSend, (pack(calls)));
    }

    /// A Roles-mediated financial call, exactly as the SDK builds it (operation CALL, shouldRevert = true).
    function financial(address to, bytes memory data) internal view returns (Call memory) {
        return financialWith(to, 0, data, CALL, true);
    }

    function financialWith(address to, uint256 value, bytes memory data, uint8 op, bool shouldRevert)
        internal
        view
        returns (Call memory)
    {
        return Call(address(roles), 0, abi.encodeCall(IRoles.execTransactionWithRole, (to, value, data, op, ROLE, shouldRevert)));
    }

    function rotation(address oldOwner, address newOwner) internal view returns (Call memory) {
        return Call(address(operatorSafe), 0, abi.encodeCall(ISafe.swapOwner, (Canonical.SENTINEL, oldOwner, newOwner)));
    }

    function batch(Call memory a, Call memory b) internal pure returns (Call[] memory c) {
        c = new Call[](2);
        (c[0], c[1]) = (a, b);
    }

    function single(Call memory a) internal pure returns (Call[] memory c) {
        c = new Call[](1);
        c[0] = a;
    }

    struct SafeTx {
        address to;
        uint256 value;
        bytes data;
        uint8 operation;
        uint256 safeTxGas;
        uint256 nonce;
    }

    function batchTx(Call[] memory calls) internal view returns (SafeTx memory t) {
        t = SafeTx(Canonical.MULTI_SEND_CALL_ONLY, 0, multiSendData(calls), DELEGATECALL, 0, operatorSafe.nonce());
    }

    function hashOf(ISafe safe, SafeTx memory t) internal view returns (bytes32) {
        return safe.getTransactionHash(t.to, t.value, t.data, t.operation, t.safeTxGas, 0, 0, address(0), address(0), t.nonce);
    }

    function sign(uint256 pk, bytes32 digest) internal pure returns (bytes memory) {
        (uint8 v, bytes32 r, bytes32 s) = vm.sign(pk, digest);
        return abi.encodePacked(r, s, v);
    }

    function submit(ISafe safe, SafeTx memory t, bytes memory sigs) internal returns (bool) {
        return safe.execTransaction(t.to, t.value, t.data, t.operation, t.safeTxGas, 0, 0, address(0), payable(address(0)), sigs);
    }

    /// Operator path: one Operator Safe transaction, signed once by the current ephemeral key, relayed by this contract.
    function execOperator(Call[] memory calls, uint256 signerPk) internal returns (bool) {
        SafeTx memory t = batchTx(calls);
        return submit(operatorSafe, t, sign(signerPk, hashOf(operatorSafe, t)));
    }

    /// Admin path: Treasury owners (2-of-3) sign a MultiSendCallOnly batch.
    function execTreasury(Call[] memory calls) internal {
        SafeTx memory t = SafeTx(
            Canonical.MULTI_SEND_CALL_ONLY, 0, multiSendData(calls), DELEGATECALL, 0, treasury.nonce()
        );
        bytes32 h = hashOf(treasury, t);
        // signatures must be sorted by signer address
        (uint256 a, uint256 b) = admins[0] < admins[1] ? (0, 1) : (1, 0);
        bytes memory sigs = abi.encodePacked(sign(adminKeys[a], h), sign(adminKeys[b], h));
        assertTrue(submit(treasury, t, sigs), "treasury config tx");
    }

    // ---------------------------------------------------------------- assertions

    function assertSoleOwner(address expected) internal view {
        address[] memory owners = operatorSafe.getOwners();
        assertEq(owners.length, 1, "operator owners");
        assertEq(owners[0], expected, "operator owner");
        assertEq(operatorSafe.getThreshold(), 1, "operator threshold");
    }

    function assertTreasuryUnchanged() internal view {
        address[] memory owners = treasury.getOwners();
        assertEq(owners.length, 3, "treasury owners length");
        for (uint256 i; i < 3; ++i) assertTrue(treasury.isOwner(admins[i]), "treasury owner");
        assertEq(treasury.getThreshold(), 2, "treasury threshold");
        (address[] memory mods,) = treasury.getModulesPaginated(Canonical.SENTINEL, 10);
        assertEq(mods.length, 1, "treasury modules");
        assertEq(mods[0], address(roles), "treasury module is Roles");
        assertEq(roles.owner(), address(treasury), "roles owner");
    }

    /// Ask Roles directly, as the Operator Safe, what it decides for a request. Returns the decoded Status.
    /// (Through the full operator path, any inner failure surfaces only as Safe's "GS013".)
    function policyStatus(address to, uint256 value, bytes memory data, uint8 op) internal returns (Status) {
        uint256 snap = vm.snapshotState();
        vm.prank(address(operatorSafe));
        Status s = Status.Ok;
        try roles.execTransactionWithRole(to, value, data, op, ROLE, true) {}
        catch (bytes memory err) {
            assertEq(bytes4(err), IRoles.ConditionViolation.selector, "expected ConditionViolation");
            s = this.decodeViolation(err);
        }
        vm.revertToState(snap);
        return s;
    }

    function decodeViolation(bytes calldata err) external pure returns (Status s) {
        (s,) = abi.decode(err[4:], (Status, bytes32));
    }

    bytes internal constant GS013 = abi.encodeWithSignature("Error(string)", "GS013");
    bytes internal constant GS026 = abi.encodeWithSignature("Error(string)", "GS026");
    bytes internal constant GS031 = abi.encodeWithSignature("Error(string)", "GS031");

    // ---------------------------------------------------------------- tiny array helpers

    function _one(address a) internal pure returns (address[] memory r) {
        r = new address[](1);
        r[0] = a;
    }

    function _b32(bytes32 a) internal pure returns (bytes32[] memory r) {
        r = new bytes32[](1);
        r[0] = a;
    }

    function _bool(bool a) internal pure returns (bool[] memory r) {
        r = new bool[](1);
        r[0] = a;
    }
}
