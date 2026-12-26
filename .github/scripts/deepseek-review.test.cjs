const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { join } = require("node:path");
const test = require("node:test");
const review = require("./deepseek-review.cjs");

const file = "db/ELF/example.4.sg";
const finding = { file, line: 1, issue: "Redundant library check", fix: "Use ELF.isLibraryPresent" };
const content = JSON.stringify({ summary: "Adds an ELF rule", findings: [finding] });

function fixture(t) {
    const env = process.env;
    process.env = { ...env, DEEPSEEK_API_KEY: "test-key" };
    delete process.env.DEEPSEEK_MODEL;
    t.after(() => { process.env = env; });
    const pr = {
        number: 42, state: "open", draft: false, title: "Test PR", body: "Test description",
        base: { ref: "master", sha: "a".repeat(40) }, head: { sha: "b".repeat(40) }, changed_files: 2
    };
    const state = {
        current: { ...pr },
        files: [
            { filename: ".github/deepseek-review.md", status: "modified", patch: "@@ -1 +1 @@\n-old\n+untrusted-guidance" },
            { filename: file, status: "added", patch: "@@ -0,0 +1 @@\n+function hasLibrary() {}" }
        ],
        comments: [], writes: [], requests: [],
        choice: { finish_reason: "stop", message: { content } }
    };
    t.mock.method(globalThis, "fetch", async (url, options) => {
        assert.equal(url, "https://api.deepseek.com/chat/completions");
        assert.equal(options.headers.Authorization, "Bearer test-key");
        assert.ok(!options.body.includes("test-key"));
        state.requests.push(JSON.parse(options.body));
        state.onRequest?.();
        return state.response || Response.json({ choices: [state.choice] });
    });

    const pulls = { get: async () => ({ data: structuredClone(state.current) }), listFiles() {} };
    const issues = {
        listComments() {},
        createComment: async params => state.writes.push({ action: "create", ...params }),
        updateComment: async params => state.writes.push({ action: "update", ...params })
    };
    const paginate = {
        async *iterator(method) {
            const rows = method === pulls.listFiles ? state.files : state.comments;
            for (const row of rows) yield { data: [row] };
        }
    };
    const github = { rest: { pulls, issues }, paginate };
    const context = {
        serverUrl: "https://github.com", repo: { owner: "owner", repo: "repo" },
        payload: { number: pr.number, pull_request: pr }
    };
    const core = { warning() {}, info() {}, notice() {} };
    state.run = () => review({ github, context, core });
    return state;
}

test("reviews all pages with the trusted instructions and ELF reference", async t => {
    const state = fixture(t);
    await state.run();
    assert.equal(state.requests.length, 1);
    const { model, messages } = state.requests[0];
    assert.equal(model, "deepseek-flash");
    const instructions = readFileSync(join(__dirname, "../deepseek-review.md"), "utf8").trim();
    const system = messages.find(message => message.role === "system").content;
    assert.ok(system.includes(instructions));
    assert.doesNotMatch(system, /untrusted-guidance/);
    assert.match(system, /isLibraryPresent\(QString sLibraryName\)/);
    const user = messages.find(message => message.role === "user").content;
    assert.match(user, /untrusted-guidance/);
    assert.match(user, /function hasLibrary/);
    assert.equal(state.writes.length, 1);
    const [post] = state.writes;
    assert.equal(post.action, "create");
    assert.equal(post.issue_number, 42);
    assert.ok(post.body.includes(finding.issue));
    assert.ok(post.body.includes(finding.fix));
    assert.ok(post.body.includes(`https://github.com/owner/repo/blob/${state.current.head.sha}/${file}#L1`));
});

test("links only added lines and rejects findings on unrelated files", async t => {
    const state = fixture(t);
    state.files[1].patch = "@@ -30,2 +30,2 @@\n context\n-old\n+new";
    state.choice.message.content = JSON.stringify({
        summary: "Changed a lookup",
        findings: [30, 31, 99].map(line => ({ ...finding, line }))
    });
    await state.run();
    assert.deepEqual(state.writes[0].body.match(/#L\d+/g), ["#L31"]);
    state.choice.message.content = JSON.stringify({ summary: "Test", findings: [{ ...finding, file: "other.sg" }] });
    await assert.rejects(state.run(), /location/);
    assert.equal(state.writes.length, 1);
});

test("updates only the existing bot review, even on a later page", async t => {
    const state = fixture(t);
    await state.run();
    const { body } = state.writes.pop();
    const bot = { login: "github-actions[bot]", type: "Bot" };
    state.comments = [
        { id: 1, user: { login: "contributor", type: "User" }, body },
        { id: 2, user: bot, body: "Another workflow" },
        { id: 3, user: bot, body }
    ];
    state.choice.message.content = JSON.stringify({ summary: "Revised rule", findings: [] });
    await state.run();
    assert.equal(state.writes.length, 1);
    assert.equal(state.writes[0].action, "update");
    assert.equal(state.writes[0].comment_id, 3);
    assert.doesNotMatch(state.writes[0].body, /Redundant library check/);
});

test("discards the review if a newer commit arrives during inference", async t => {
    const state = fixture(t);
    state.onRequest = () => { state.current.head = { sha: "c".repeat(40) }; };
    await state.run();
    assert.equal(state.requests.length, 1);
    assert.deepEqual(state.writes, []);
});

test("limits the input and renders model text without HTML or mentions", async t => {
    const state = fixture(t);
    state.current.body = "x".repeat(9000);
    state.files[1].patch = "y".repeat(70000);
    state.choice.message.content = JSON.stringify({ summary: "Check <b>@team</b> https://example.org", findings: [] });
    await state.run();
    const input = JSON.parse(state.requests[0].messages.find(message => message.role === "user").content);
    assert.ok(input.description_truncated && input.files[1].truncated);
    assert.equal(input.description.length, 8000);
    assert.equal(input.files.reduce((sum, f) => sum + f.patch.length, 0), 60000);
    assert.doesNotMatch(state.writes[0].body, /<b>|@team|https:\/\//);
});

test("skips inference without a key or text patches", async t => {
    const state = fixture(t);
    delete process.env.DEEPSEEK_API_KEY;
    await state.run();
    assert.deepEqual(state.writes, []);
    process.env.DEEPSEEK_API_KEY = "test-key";
    state.files = [{ filename: "image.png", status: "added" }];
    state.current.changed_files = 1;
    await state.run();
    assert.deepEqual(state.requests, []);
    assert.match(state.writes[0].body, /no text patches/i);
});

test("handles a custom model and API errors without publishing the error body", async t => {
    const state = fixture(t);
    process.env.DEEPSEEK_MODEL = "custom-model";
    state.response = new Response("sensitive error details", { status: 429 });
    await assert.rejects(state.run(), { message: "DeepSeek request failed (HTTP 429)." });
    assert.equal(state.requests[0].model, "custom-model");
    assert.deepEqual(state.writes, []);
});

test("rejects malformed or truncated model output before posting", async t => {
    const state = fixture(t);
    state.choice.message.content = "invalid JSON";
    await assert.rejects(state.run());
    state.choice = { finish_reason: "length", message: { content } };
    await assert.rejects(state.run());
    assert.deepEqual(state.writes, []);
});
