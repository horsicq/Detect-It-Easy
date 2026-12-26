const { existsSync, readFileSync } = require("node:fs");
const { join } = require("node:path");

const root = join(__dirname, "../..");
const marker = "<!-- die-deepseek-review -->";
const descriptionLimit = 8000;
const read = path => readFileSync(join(root, path), "utf8");

function instructions(files) {
    const prompt = read(".github/deepseek-review.md").trim();
    if (!prompt) throw new Error("Missing DeepSeek review instructions.");
    const sections = [prompt, read("CONTRIBUTING.md")];
    const formats = new Set();
    for (const { filename } of files) {
        const match = /^(?:db|db_extra|db_custom|dbs_min\/db)\/([A-Za-z0-9_]+)\//.exec(filename);
        if (match) formats.add(match[1]);
        if (/^db[^/]*\/PE\/dotnet\//i.test(filename)) formats.add("DOTNET");
    }
    if (!formats.size && !files.some(f => f.filename.startsWith("db/") || f.filename.endsWith(".sg"))) {
        return sections.join("\n\n");
    }

    sections.push(read("CODE-FORMATTING.md"));
    // Only read declarations from the trusted checkout. Preserve source line numbers.
    function index(path, pattern) {
        if (!existsSync(join(root, path))) return;
        const lines = read(path).split(/\r?\n/).flatMap((line, i) =>
            pattern.test(line) ? [`${i + 1} ${line}`] : []);
        if (lines.length) sections.push(`## ${path}\n${lines.join("\n")}`);
    }

    const helpers = /^(?:function \w+|[\w.]+\s*=\s*function)\s*\(/;
    index("db/_init", helpers);
    index("db/_runtime_helpers", helpers);
    for (const name of new Set(["Global", "Binary", "Util", ...formats])) {
        index(`help/${name}.md`, /^\*\*.*\(/);
        index(`db/${name}/_init`, helpers);
    }
    return sections.join("\n\n");
}

async function collectPatches(github, pull) {
    const files = [];
    let remaining = 60000;
    const pages = github.paginate.iterator(github.rest.pulls.listFiles, { ...pull, per_page: 100 });
    for await (const { data } of pages) {
        for (const { filename, previous_filename, status, patch } of data) {
            if (!patch) continue;
            const excerpt = patch.slice(0, remaining);
            files.push({ filename, previous_filename, status, patch: excerpt, truncated: excerpt.length < patch.length });
            remaining -= excerpt.length;
            if (!remaining || files.length === 100) return files;
        }
    }
    return files;
}

async function analyze(pr, files, key) {
    const description = pr.body || "";
    const input = {
        title: pr.title,
        description: description.slice(0, descriptionLimit),
        description_truncated: description.length > descriptionLimit,
        omitted_files: pr.changed_files - files.length,
        files
    };
    const response = await fetch("https://api.deepseek.com/chat/completions", {
        method: "POST",
        headers: { Authorization: `Bearer ${key}`, "Content-Type": "application/json" },
        redirect: "error",
        signal: AbortSignal.timeout(120000),
        body: JSON.stringify({
            model: process.env.DEEPSEEK_MODEL || "deepseek-flash",
            messages: [
                { role: "system", content: instructions(files) },
                { role: "user", content: JSON.stringify(input) }
            ],
            response_format: { type: "json_object" },
            thinking: { type: "disabled" },
            max_tokens: 2500
        })
    });
    if (!response.ok) throw new Error(`DeepSeek request failed (HTTP ${response.status}).`);

    // Avoid echoing raw response bodies or model content into Actions logs.
    let result;
    try {
        const [choice] = (await response.json()).choices;
        if (choice.finish_reason === "stop") result = JSON.parse(choice.message.content);
    } catch {
        throw new Error("DeepSeek returned invalid JSON.");
    }
    if (!Array.isArray(result?.findings) || result.findings.length > 5) {
        throw new Error("DeepSeek returned an incomplete or invalid review.");
    }
    return result;
}

// Keep GitHub formatting under the workflow's control, including links and mentions.
function plain(value) {
    if (typeof value !== "string" || !value.trim() || value.length > 1500) {
        throw new Error("Invalid text in DeepSeek review.");
    }
    return value.trim().replace(/\s+/g, " ")
        .replace(/[&<>@#\\`*_[\]|~]/g, c => `&#${c.charCodeAt(0)};`)
        .replace(/\b(https?|ftp):\/\//gi, "$1&#58;//").replace(/\bwww\./gi, "www&#46;");
}

function isAddedLine(patch, target) {
    let number = 0;
    for (const row of patch.split("\n")) {
        const hunk = /^@@ -\d+(?:,\d+)? \+(\d+)/.exec(row);
        if (hunk) number = Number(hunk[1]);
        else if (row.startsWith("+") || row.startsWith(" ")) {
            if (number === target) return row.startsWith("+");
            number++;
        }
    }
    return false;
}

function render(result, files, sourceUrl) {
    const lines = [plain(result.summary)];
    for (const { file, line, issue, fix } of result.findings) {
        const changed = files.find(f => f.filename === file);
        if ((!changed && file !== "PR description") || !Number.isSafeInteger(line) || line < 0) {
            throw new Error("Invalid finding location in DeepSeek review.");
        }
        let location = plain(file);
        if (changed && line && isAddedLine(changed.patch, line)) {
            const path = file.split("/").map(encodeURIComponent).join("/");
            location = `[${location}:${line}](<${sourceUrl}/${path}#L${line}>)`;
        }
        lines.push(`- **${location}** — ${plain(issue)} ${plain(fix)}`);
    }
    if (!result.findings.length) lines.push("No actionable issues found in the supplied changes.");
    return lines.join("\n\n");
}

module.exports = async ({ github, context, core }) => {
    const key = process.env.DEEPSEEK_API_KEY;
    if (!key) {
        core.warning("Set the DEEPSEEK_API_KEY Actions secret to enable DeepSeek PR reviews.");
        return;
    }
    const event = context.payload.pull_request;
    const pull = { ...context.repo, pull_number: event.number };
    const { data: pr } = await github.rest.pulls.get(pull);
    if (pr.state !== "open" || pr.draft || pr.head.sha !== event.head.sha) return;

    const files = await collectPatches(github, pull);
    const sourceUrl = `${context.serverUrl}/${pull.owner}/${pull.repo}/blob/${event.head.sha}`;
    const review = files.length
        ? render(await analyze(pr, files, key), files, sourceUrl)
        : "GitHub supplied no text patches. No AI review was performed.";
    const partial = files.some(f => f.truncated) || (pr.body || "").length > descriptionLimit;
    const coverage = `Text patches included for ${files.length} of ${pr.changed_files} changed files.` +
        (partial ? " Some input was truncated." : "");
    const body = `${marker}\n## DeepSeek review · \`${pr.head.sha.slice(0, 8)}\`\n\n${review}\n\n---\n_${coverage} Advisory only._`;

    const issue = { ...context.repo, issue_number: event.number };
    const { issues } = github.rest;
    let previous;
    for await (const { data } of github.paginate.iterator(issues.listComments, { ...issue, per_page: 100 })) {
        previous = data.find(c => c.user?.login === "github-actions[bot]" && c.body?.startsWith(marker));
        if (previous) break;
    }

    // A force-push, edit or draft conversion can happen while the model is working.
    const { data: latest } = await github.rest.pulls.get(pull);
    if (latest.state !== "open" || latest.draft || latest.head.sha !== event.head.sha ||
        latest.base.ref !== pr.base.ref || latest.title !== pr.title || latest.body !== pr.body) return;

    if (previous) {
        await issues.updateComment({ ...context.repo, comment_id: previous.id, body });
    } else {
        await issues.createComment({ ...issue, body });
    }
};
