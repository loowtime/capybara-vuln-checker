const assert = require("node:assert/strict");
const fs = require("node:fs");
const test = require("node:test");
const vm = require("node:vm");

const source = fs.readFileSync("src/popup/scripts/scan-authorization.js", "utf8");

function loadAuthorization() {
  const context = vm.createContext({ window: {}, URL });
  vm.runInContext(source, context, { filename: "scan-authorization.js" });
  return context.window.CapybaraScanAuthorization;
}

test("requires a fresh authorization for each scan and binds it to one origin", () => {
  const authorization = loadAuthorization();

  assert.equal(authorization.consume("https://site.example.test", true), false);
  authorization.authorize("https://site.example.test");
  assert.equal(authorization.consume("https://other.example.test", true), false);
  assert.equal(authorization.consume("https://site.example.test", true), false);
  authorization.authorize("https://site.example.test");
  assert.equal(authorization.consume("https://site.example.test", false), false);
  authorization.authorize("https://site.example.test");
  assert.equal(authorization.consume("https://site.example.test", true), true);
  assert.equal(authorization.consume("https://site.example.test", true), false);
});

test("rejects non-origin authorization scopes", () => {
  const authorization = loadAuthorization();

  assert.throws(
    () => authorization.authorize("https://site.example.test/private"),
    /exakten HTTP-\/HTTPS-Origin/
  );
  assert.equal(authorization.consume("https://site.example.test", true), false);
});
