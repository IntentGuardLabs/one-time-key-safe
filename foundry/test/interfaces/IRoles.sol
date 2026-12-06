// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

/// Minimal interface for the canonical Zodiac Roles Modifier v2.1.0 mastercopy (0x9646…D337).
/// Enum orderings copied from the deployed source (contracts/Types.sol, contracts/PermissionChecker.sol).
enum ParameterType {
    None,
    Static,
    Dynamic,
    Tuple,
    Array,
    Calldata,
    AbiEncoded
}

enum Operator {
    Pass, // 0
    And,
    Or,
    Nor,
    _Placeholder04,
    Matches, // 5
    ArraySome,
    ArrayEvery,
    ArraySubset,
    _Placeholder09,
    _Placeholder10,
    _Placeholder11,
    _Placeholder12,
    _Placeholder13,
    _Placeholder14,
    EqualToAvatar, // 15
    EqualTo, // 16
    GreaterThan,
    LessThan, // 18
    SignedIntGreaterThan,
    SignedIntLessThan,
    Bitmask,
    Custom,
    _Placeholder23,
    _Placeholder24,
    _Placeholder25,
    _Placeholder26,
    _Placeholder27,
    WithinAllowance, // 28
    EtherWithinAllowance,
    CallWithinAllowance,
    _Placeholder31
}

enum ExecutionOptions {
    None,
    Send,
    DelegateCall,
    Both
}

enum Status {
    Ok,
    DelegateCallNotAllowed,
    TargetAddressNotAllowed,
    FunctionNotAllowed,
    SendNotAllowed,
    OrViolation,
    NorViolation,
    ParameterNotAllowed,
    ParameterLessThanAllowed,
    ParameterGreaterThanAllowed,
    ParameterNotAMatch,
    NotEveryArrayElementPasses,
    NoArrayElementPasses,
    ParameterNotSubsetOfAllowed,
    BitmaskOverflow,
    BitmaskNotAllowed,
    CustomConditionViolation,
    AllowanceExceeded,
    CallAllowanceExceeded,
    EtherAllowanceExceeded
}

struct ConditionFlat {
    uint8 parent;
    ParameterType paramType;
    Operator operator;
    bytes compValue;
}

interface IRoles {
    error NoMembership();
    error ConditionViolation(Status status, bytes32 info);
    error ModuleTransactionFailed();
    error NotAuthorized(address sender);
    error OwnableUnauthorizedAccount(address account);

    event AssignRoles(address module, bytes32[] roleKeys, bool[] memberOf);

    function owner() external view returns (address);
    function avatar() external view returns (address);
    function target() external view returns (address);
    function isModuleEnabled(address module) external view returns (bool);
    function moduleTxHash(bytes calldata data, bytes32 salt) external view returns (bytes32);

    function assignRoles(address module, bytes32[] calldata roleKeys, bool[] calldata memberOf) external;
    function disableModule(address prevModule, address module) external;
    function allowTarget(bytes32 roleKey, address targetAddress, ExecutionOptions options) external;
    function scopeTarget(bytes32 roleKey, address targetAddress) external;
    function scopeFunction(
        bytes32 roleKey,
        address targetAddress,
        bytes4 selector,
        ConditionFlat[] memory conditions,
        ExecutionOptions options
    ) external;

    function execTransactionWithRole(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        bytes32 roleKey,
        bool shouldRevert
    ) external returns (bool success);
}

interface IModuleProxyFactory {
    function deployModule(address masterCopy, bytes memory initializer, uint256 saltNonce)
        external
        returns (address proxy);
}
