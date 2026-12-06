/**
 * Reads branch and commit information from a repository's Git directory as plain text.
 * No Git process is spawned, so repository configuration (hooks, fsmonitor, aliases) is never executed.
 */
import { constants } from "node:fs";
import { type FileHandle, lstat, open } from "node:fs/promises";
import { dirname, isAbsolute, join, resolve } from "node:path";

export interface GitMetadata {
	gitBranch: string;
	gitCommit?: string;
}

interface GitDirectories {
	gitDir: string;
	commonDir: string;
}

const SMALL_FILE_LIMIT = 64 * 1024;
const PACKED_REFS_LIMIT = 16 * 1024 * 1024;
const MAX_PARENT_DIRECTORIES = 128;
const MAX_SYMBOLIC_REF_DEPTH = 5;
const OBJECT_ID = /^(?:[0-9a-f]{40}|[0-9a-f]{64})$/;
const NO_REPOSITORY: GitMetadata = { gitBranch: "No Git repository" };

/** Report the branch and commit of the repository containing root, like `git symbolic-ref` and `git rev-parse`. */
export async function readGitMetadata(root: string): Promise<GitMetadata> {
	try {
		const directories = await findGitDirectories(root);
		if (!directories) return NO_REPOSITORY;
		const head = (await readSmallFile(join(directories.gitDir, "HEAD"), SMALL_FILE_LIMIT))?.trim();
		if (!head) return NO_REPOSITORY;
		if (OBJECT_ID.test(head)) return { gitBranch: "Detached HEAD", gitCommit: head };
		const ref = parseSymbolicRef(head);
		if (!ref) return NO_REPOSITORY;
		const branch = ref.startsWith("refs/heads/") ? ref.slice("refs/heads/".length) : ref.slice("refs/".length);
		return { gitBranch: branch.slice(0, 160), gitCommit: await resolveRef(directories, ref, 0) };
	} catch {
		return NO_REPOSITORY;
	}
}

async function findGitDirectories(root: string): Promise<GitDirectories | undefined> {
	let directory = resolve(root);
	for (let depth = 0; depth < MAX_PARENT_DIRECTORIES; depth++) {
		const candidate = join(directory, ".git");
		const stats = await lstat(candidate).catch(() => undefined);
		let gitDir: string | undefined;
		if (stats?.isDirectory()) gitDir = candidate;
		else if (stats?.isFile()) {
			// Worktrees and submodules use a `.git` file containing `gitdir: <path>`.
			const target = /^gitdir:\s*(.+?)\s*$/m.exec((await readSmallFile(candidate, SMALL_FILE_LIMIT)) ?? "")?.[1];
			if (target) gitDir = isAbsolute(target) ? target : resolve(directory, target);
		}
		if (gitDir) {
			const common = (await readSmallFile(join(gitDir, "commondir"), SMALL_FILE_LIMIT))?.trim();
			return { gitDir, commonDir: common ? resolve(gitDir, common) : gitDir };
		}
		const parent = dirname(directory);
		if (parent === directory) return undefined;
		directory = parent;
	}
	return undefined;
}

function parseSymbolicRef(content: string): string | undefined {
	const ref = /^ref:\s*(\S+)$/.exec(content)?.[1];
	// Git's own ref-name rules exclude every form that could leave the refs directory.
	if (
		!ref ||
		!ref.startsWith("refs/") ||
		/(?:^|\/)\.|\.\.|\/\/|\/$|\.lock(?:\/|$)|@\{|[\p{Cc}\s~^:?*[\\]/u.test(ref) ||
		ref.length > 1024
	)
		return undefined;
	return ref;
}

async function resolveRef(directories: GitDirectories, ref: string, depth: number): Promise<string | undefined> {
	if (depth > MAX_SYMBOLIC_REF_DEPTH) return undefined;
	for (const base of new Set([directories.gitDir, directories.commonDir])) {
		const content = (await readSmallFile(join(base, ref), SMALL_FILE_LIMIT))?.trim();
		if (!content) continue;
		if (OBJECT_ID.test(content)) return content;
		const target = parseSymbolicRef(content);
		return target ? resolveRef(directories, target, depth + 1) : undefined;
	}
	const packed = await readSmallFile(join(directories.commonDir, "packed-refs"), PACKED_REFS_LIMIT);
	for (const line of packed?.split("\n") ?? []) {
		const match = /^([0-9a-f]{40}|[0-9a-f]{64}) (\S+)\r?$/.exec(line);
		if (match?.[2] === ref) return match[1];
	}
	return undefined;
}

async function readSmallFile(path: string, limit: number): Promise<string | undefined> {
	let handle: FileHandle | undefined;
	try {
		handle = await open(path, constants.O_RDONLY | (constants.O_NONBLOCK ?? 0));
		const stats = await handle.stat();
		if (!stats.isFile() || stats.size > limit) return undefined;
		const buffer = Buffer.alloc(stats.size);
		let total = 0;
		while (total < buffer.length) {
			const { bytesRead } = await handle.read(buffer, total, buffer.length - total, total);
			if (!bytesRead) break;
			total += bytesRead;
		}
		return buffer.toString("utf8", 0, total);
	} catch {
		return undefined;
	} finally {
		await handle?.close();
	}
}
