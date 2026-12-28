// Writes the text of a release on GitHub, with a link to every file.
// Usage: node scripts/release-notes.mjs <version> <image with digest> <directory with the files>
import { readdirSync, readFileSync } from 'node:fs';

const [version, image, directory] = process.argv.slice(2);
if (!/^[\w.-]+$/.test(version ?? '') || !image?.includes('@sha256:') || !directory) {
  throw new Error('Expected a version, an image with its digest and a directory');
}
const repository = 'https://github.com/Nemu-x/Cyphrnex';
const source = `${repository}/blob/v${version}`;
const files = readdirSync(directory);

/** Link to the only file with this ending. A release without it must not appear. */
function download(ending, label) {
  const found = files.filter((name) => name.endsWith(ending));
  if (found.length !== 1) throw new Error(`Expected one file ending with ${ending}`);
  return `[${label}](${repository}/releases/download/v${version}/${found[0]})`;
}

const sections = readFileSync('CHANGELOG.md', 'utf8').split(/^## /m).slice(1);
const section = sections.find((text) => text.split(/\s/, 1)[0] === version);
if (!section) throw new Error(`CHANGELOG.md has no section for ${version}`);
const changes = section
  .slice(section.indexOf('\n'))
  // The warning is already at the top.
  .replace('**Do not store real secrets.** ', '')
  // Links of the changelog are relative to the repository.
  .replaceAll(/\]\((?!https?:)([^)]+)\)/g, `](${source}/$1)`)
  .trim();
// A long list would hide the rest of the page.
const long = changes.split('\n').length > 30;
const [summary] = changes.split('\n\n', 1);
const whatIsNew = long
  ? `${summary}\n\n<details>\n<summary><b>Show all changes</b></summary>\n\n${changes
      .slice(summary.length)
      .trim()}\n\n</details>`
  : changes;

console.log(`> [!WARNING]
> **Experimental. Do not store real secrets.** Nobody outside the project has reviewed the encryption or audited the security. You use it at your own risk.

## Download

| | For | File | |
| :---: | --- | --- | --- |
| 🐳 | **Server** with Docker | ${download('-docker.zip', 'docker.zip')} | [How to install](${source}/README.md#server) |
| 🪟 | **Windows** | ${download('-setup.exe', 'setup.exe')} | [How to install](${source}/docs/operations/desktop.md#install) |
| 🐧 | **Linux** | ${download('.deb', '.deb')} · ${download('.rpm', '.rpm')} | [How to install](${source}/docs/operations/desktop.md#install) |
| 🍎 | **macOS**, Apple silicon | ${download('.dmg', '.dmg')} | **Never tried on a Mac** |
| 🧩 | **Browser extension** | ${download('-chrome.zip', 'Chrome')} · ${download('-edge.zip', 'Edge')} · ${download('-firefox.zip', 'Firefox')} | [How to install](${source}/docs/operations/browser-extension.md#install) |

Start with the server, the other programs connect to it. On phones, open the web vault of your server and add it to the home screen. Only want to look? **[Try the demo](https://nemu-x.github.io/Cyphrnex/)**

## What is new

${whatIsNew}

## Check your download

The desktop packages are **not signed by a known publisher**, so Windows and macOS warn about them. This shows whether a file was built on GitHub from this source:

\`\`\`sh
gh attestation verify <file> --repo Nemu-x/Cyphrnex
\`\`\`

<details>
<summary><b>Container image, checksums and source</b></summary>

Image for AMD64 and ARM64:

\`\`\`text
${image}
\`\`\`

${download('SHA256SUMS', 'SHA256SUMS')} · ${download('-source.tar.gz', 'Source')}

</details>

[What works, and what was never tested](${source}/docs/STATUS.md) · [Security](${source}/README.md#security) · [Changelog](${source}/CHANGELOG.md)`);
