const test = require("node:test");
const assert = require("node:assert/strict");

const {
    intervalValue,
    refreshDecision
} = require("../app/static/js/auto_refresh.js");

test("supported intervals", () => {
    for (const value of [0, 15, 30, 60, 180]) {
        assert.equal(intervalValue(String(value)), value);
    }
});

test("invalid intervals use fallback", () => {
    assert.equal(intervalValue("999", 30), 30);
    assert.equal(intervalValue(null, 30), 30);
});

test("disabled refresh", () => {
    assert.equal(
        refreshDecision(50000, 1000, 0, false).reload,
        false
    );
});

test("pause prevents refresh", () => {
    const state = refreshDecision(50000, 1000, 30, true);
    assert.equal(state.reload, false);
    assert.equal(state.deadline, 80000);
});

test("countdown before deadline", () => {
    const state = refreshDecision(5000, 10000, 15, false);
    assert.equal(state.remaining, 5);
    assert.equal(state.reload, false);
});

test("refresh at deadline", () => {
    assert.equal(
        refreshDecision(10000, 10000, 15, false).reload,
        true
    );
});
