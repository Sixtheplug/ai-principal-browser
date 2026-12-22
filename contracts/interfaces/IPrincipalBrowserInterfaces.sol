// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

/// @notice Arbitrum Nitro ArbSys precompile at 0x0000000000000000000000000000000000000064.
///         On Robinhood Chain (4663), block.number tracks L1 Ethereum blocks intermittently;
///         always use arbBlockNumber() for L2 velocity caps.
interface IArbSys {
    function arbBlockNumber() external view returns (uint256);
    function arbChainID() external view returns (uint256);
}

/// @notice Arbitrum Nitro ArbGasInfo precompile at 0x000000000000000000000000000000000000006C.
interface IArbGasInfo {
    /// @notice Returns (perL2Tx, perL1CalldataByte, perStorageAllocation, perArbGasBase, perArbGasCongestion, perArbGasTotal).
    function getPricesInWei()
        external
        view
        returns (uint256, uint256, uint256, uint256, uint256, uint256);

    function getL1BaseFeeEstimate() external view returns (uint256);
}

/// @notice Robinhood Chain Stock Token (ERC-20 + ERC-8056 multiplier extension).
interface IERC8056 {
    function balanceOf(address account) external view returns (uint256);
    function decimals() external view returns (uint8);
    /// @notice Shares-per-token multiplier scaled by 1e18.
    function uiMultiplier() external view returns (uint256);
}

/// @notice Chainlink L2 Sequencer Uptime Feed.
interface ISequencerUptimeFeed {
    /// @notice Returns (roundId, answer [0=UP, 1=DOWN], startedAt, updatedAt, answeredInRound).
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

/// @notice Chainlink Tokenized Equity Feed with advisory oraclePaused() flag.
interface IStockTokenFeed {
    function decimals() external view returns (uint8);
    /// @notice Advisory pause flag during corporate actions/splits (NOT enforced by feed).
    function oraclePaused() external view returns (bool);
    /// @notice Returns (roundId, answer [multiplier-adjusted price], startedAt, updatedAt, answeredInRound).
    function latestRoundData()
        external
        view
        returns (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound);
}

/// @notice ERC-8004 Identity, Reputation & Validation registry interface.
interface IERC8004Registry {
    function agentIdOf(address sovereignAccount) external view returns (uint256);
    function isActive(uint256 agentId) external view returns (bool);
}
