"use strict";
const assert = require("node:assert/strict");
const html = require("fs").readFileSync(__dirname + "/../web/index.html", "utf8");
const pending = [];
const source = html.slice(html.indexOf("let pageBuild ="), html.indexOf("/* ---------- speed limit"));
const context = {
  fetch: () => new Promise(resolve => pending.push(downloads => resolve({ok:true, json:async () => ({downloads, version:1, build:1})}))),
  renderDownloads() {}, artCss() {}, browserLang: () => "en", langFromUser:true, lang:"en",
  $: () => ({}), tab:"none", state:null, TV:false,
  loadHistory() {}, loadExtractions() {}, loadPkg() {}
};
for (const name of "Phone Job ExNow RestHint Settings Catch Torbox UseTb Torrents Update SupportAsk".split(" ")) context["render" + name] = () => {};
require("vm").runInNewContext(source + "\nthis.locked = id => pendingDownloads.has(id);", context);
(async () => {
  const stale = context.poll();
  const fresh = context.poll();
  pending[1](["running"]); await fresh;
  pending[0](["paused"]); await stale;
  assert.deepEqual(context.state.downloads, ["running"]);
  let calls = 0;
  const old = context.poll();
  const submit = () => context.downloadAction(3, async () => { calls++; });
  const first = submit(); await submit();
  assert.equal(calls, 1);
  pending[2](["running"]); await old;
  assert(context.locked(3));
  pending[3](["paused"]); await first;
  assert(!context.locked(3));
  assert.deepEqual(context.state.downloads, ["paused"]);
  console.log("test_download_actions: 5 checks, 0 failures");
})().catch(e => {console.error(e);process.exitCode=1;});
