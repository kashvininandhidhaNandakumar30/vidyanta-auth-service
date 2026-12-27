'use strict';

// In-memory data for this practice lab. Data resets when the server restarts.
function createStore() {
  return { users: new Map(), sessions: new Map() };
}

module.exports = { createStore };
