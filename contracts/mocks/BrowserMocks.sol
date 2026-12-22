// SPDX-License-Identifier: Apache-2.0
pragma solidity ^0.8.28;

contract MockArbSys {
    uint256 public currentL2Block = 136_500_000;

    function setL2Block(uint256 b) external {
        currentL2Block = b;
    }

    function arbBlockNumber() external view returns (uint256) {
        return currentL2Block;
    }

    function arbChainID() external pure returns (uint256) {
        return 4663;
    }
}

contract MockArbGasInfo {
    uint256 public perL2Tx = 100_000_000;
    uint256 public perL1Byte = 500_000_000;

    function getPricesInWei()
        external
        view
        returns (uint256, uint256, uint256, uint256, uint256, uint256)
    {
        return (perL2Tx, perL1Byte, 0, perL2Tx, 0, perL2Tx);
    }

    function getL1BaseFeeEstimate() external view returns (uint256) {
        return perL1Byte;
    }
}

contract MockERC8056 {
    string public symbol;
    uint8 public constant decimals = 18;
    uint256 public uiMultiplier = 1e18;
    mapping(address => uint256) public balanceOf;

    constructor(string memory _symbol) {
        symbol = _symbol;
    }

    function setUiMultiplier(uint256 mult) external {
        uiMultiplier = mult;
    }
}

contract MockSequencerUptimeFeed {
    int256 public answer = 0;
    uint256 public startedAt = 1;

    function setState(int256 _answer, uint256 _startedAt) external {
        answer = _answer;
        startedAt = _startedAt;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, answer, startedAt, block.timestamp, 1);
    }
}

contract MockStockTokenFeed {
    uint8 public constant decimals = 8;
    bool public oraclePaused = false;
    int256 public price = 500_00000000;
    uint256 public updatedAt;

    constructor() {
        updatedAt = block.timestamp;
    }

    function setFeed(int256 _price, bool _paused, uint256 _updatedAt) external {
        price = _price;
        oraclePaused = _paused;
        updatedAt = _updatedAt;
    }

    function latestRoundData() external view returns (uint80, int256, uint256, uint256, uint80) {
        return (1, price, updatedAt, updatedAt, 1);
    }
}
