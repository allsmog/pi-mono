import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { analyzeProject } from "../src/flow/analyzer.ts";
import { extractImportBindings } from "../src/flow/imports.ts";
import type { FlowGraph } from "../src/flow/types.ts";

/** Blank string contents the way the scanner's masking does, for direct binding-table tests. */
function blankStrings(source: string): string {
	return source.replace(/(["'])[^"'\n]*\1/g, (literal) => " ".repeat(literal.length));
}

function bindingsOf(language: string, source: string): Record<string, string> {
	const table = extractImportBindings(language, source, blankStrings(source));
	return Object.fromEntries([...table].map(([name, binding]) => [name, [binding.module, ...binding.path].join(" ")]));
}

describe("import binding table", () => {
	it("binds ES default, named, aliased and namespace imports", () => {
		expect(
			bindingsOf(
				"TypeScript",
				[
					'import express, { Router as R } from "express";',
					'import * as fsp from "node:fs/promises";',
					'import { readFile as rf, writeFile, default as pg } from "fs";',
					'import type { Pool } from "pg";',
					'export { db } from "./db";',
				].join("\n"),
			),
		).toEqual({
			express: "express",
			R: "express Router",
			fsp: "node:fs/promises",
			rf: "fs readFile",
			writeFile: "fs writeFile",
			pg: "fs",
			Pool: "pg Pool",
		});
	});

	it("binds CommonJS require, destructuring, member access and literal dynamic imports", () => {
		expect(
			bindingsOf(
				"JavaScript",
				[
					'const fs = require("fs").promises;',
					'const { request, fetch: undiciFetch } = require("undici");',
					'const axios = require("axios").default;',
					'const mod = await import("./db.js");',
					'exports.client = require("got");',
					'const { a = 1 } = require("defaults");',
				].join("\n"),
			),
		).toEqual({
			fs: "fs promises",
			request: "undici request",
			undiciFetch: "undici fetch",
			axios: "axios",
			mod: "./db.js",
		});
	});

	it("binds Python imports, aliases and parenthesized lists", () => {
		expect(
			bindingsOf(
				"Python",
				[
					"import os, urllib.request",
					"import boto3 as aws",
					"from requests import get as fetch, Session",
					"from .db import (",
					"    engine,",
					"    SessionLocal as Local,",
					")",
					"from x import *",
				].join("\n"),
			),
		).toEqual({
			os: "os",
			urllib: "urllib",
			aws: "boto3",
			fetch: "requests get",
			Session: "requests Session",
			engine: ".db engine",
			Local: ".db SessionLocal",
		});
	});

	it("binds Rust use trees with groups, self and renames", () => {
		expect(
			bindingsOf(
				"Rust",
				[
					"use std::fs::{self, write as save};",
					"use reqwest::Client as Http;",
					"use sqlx::{postgres::PgPoolOptions, Row};",
					"use crate::db::POOL;",
					"use tokio::*;",
				].join("\n"),
			),
		).toEqual({
			fs: "std fs",
			save: "std fs write",
			Http: "reqwest Client",
			PgPoolOptions: "sqlx postgres PgPoolOptions",
			Row: "sqlx Row",
			POOL: "crate db POOL",
		});
	});
});

describe("module-aware call classification", () => {
	let project: string;

	beforeEach(async () => {
		project = await mkdtemp(join(tmpdir(), "pi-flow-imports-"));
	});

	afterEach(async () => {
		await rm(project, { recursive: true, force: true });
	});

	async function write(path: string, lines: string[]): Promise<void> {
		await mkdir(dirname(join(project, path)), { recursive: true });
		await writeFile(join(project, path), lines.join("\n"));
	}

	/** `line kind resource` for every I/O evidence line of one file. */
	function hits(graph: FlowGraph, path: string): string[] {
		const found: string[] = [];
		for (const edge of graph.edges) {
			if (edge.kind === "dependency") continue;
			const resource = edge.source.startsWith("component:") ? edge.target : edge.source;
			for (const item of edge.evidence) if (item.file === path) found.push(`${item.line} ${edge.kind} ${resource}`);
		}
		return found.sort((a, b) => Number.parseInt(a, 10) - Number.parseInt(b, 10) || a.localeCompare(b));
	}

	it("classifies calls on aliased imports by the module they come from", async () => {
		await write("src/files.ts", [
			'import { readFile as rf } from "node:fs/promises";',
			'import * as fsp from "node:fs/promises";',
			'import { spawn as run } from "node:child_process";',
			'const { request } = require("undici");',
			'import fetchIt from "node-fetch";',
			'await rf("a");',
			'await fsp.rm("b");',
			'run("ls");',
			'await request("https://example.invalid");',
			'await fetchIt("https://example.invalid");',
		]);
		await write("tool/app.py", [
			"from requests import get as fetch",
			"import shutil, os",
			'fetch("https://example.invalid")',
			'shutil.copy("a", "b")',
			'os.makedirs("c")',
		]);
		const graph = await analyzeProject(project);
		expect(hits(graph, "src/files.ts")).toEqual([
			"6 read host:filesystem",
			"7 write host:filesystem",
			"8 execute host:processes",
			"9 network network:services",
			"10 network network:services",
		]);
		expect(hits(graph, "tool/app.py")).toEqual([
			"3 network network:services",
			"4 write host:filesystem",
			"5 write host:filesystem",
		]);
	});

	it("tracks client objects created from known modules and the clients derived from them", async () => {
		await write("src/store.ts", [
			'import { Pool } from "pg";',
			'import { createClient } from "redis";',
			'import axios from "axios";',
			'import { MongoClient } from "mongodb";',
			"const pool = new Pool();",
			"const cache = createClient();",
			'const api = axios.create({ baseURL: "https://example.invalid" });',
			"const mongo = new MongoClient(url);",
			"export async function save(id: string) {",
			'  await pool.query("INSERT INTO items (id) VALUES ($1)", [id]);',
			'  const rows = await pool.query("SELECT id FROM items");',
			"  rows.rows.map((row) => row.id);",
			'  await cache.get("k");',
			'  await api.post("/items", { id });',
			'  const users = mongo.db("app").collection("users");',
			"  await users.insertOne({ id });",
			'  pool.on("error", () => {});',
			"}",
		]);
		await write("tool/jobs.py", [
			"import boto3",
			"import redis",
			"import sqlite3",
			's3 = boto3.client("s3")',
			"r = redis.Redis()",
			'with sqlite3.connect("x.db") as conn:',
			'    conn.execute("DELETE FROM jobs")',
			's3.put_object(Bucket="b", Key="k")',
			'r.get("k")',
		]);
		await write("crate/src/main.rs", [
			"use reqwest::Client;",
			"async fn run() {",
			"    let client = Client::builder().build().unwrap();",
			'    client.get("https://example.invalid").send().await.unwrap();',
			'    let rows = sqlx::query("SELECT 1").fetch_all(&pool).await.unwrap();',
			"}",
		]);
		const graph = await analyzeProject(project);
		expect(hits(graph, "src/store.ts")).toEqual([
			"10 write network:database",
			"11 read network:database",
			"13 read network:database",
			"14 network network:services",
			"16 write network:database",
		]);
		expect(hits(graph, "tool/jobs.py")).toEqual([
			"7 write host:database",
			"8 network network:services",
			"9 read network:database",
		]);
		expect(hits(graph, "crate/src/main.rs")).toEqual(["4 network network:services", "5 read network:database"]);
		expect(graph.nodes.find((node) => node.id === "network:database")).toMatchObject({
			kind: "store",
			boundary: "network",
		});
	});

	it("binds clients through type annotations and Python `with ... as` targets", async () => {
		await write("api/routes.py", [
			"from fastapi import Depends",
			"from sqlalchemy.orm import Session",
			"import httpx",
			"def create(db: Session = Depends(get_db)):",
			"    db.add(item)",
			"    db.commit()",
			"    with httpx.Client() as client:",
			'        client.get("https://example.invalid")',
		]);
		await write("src/repo.ts", [
			'import { Pool } from "pg";',
			"export class Repo {",
			"  constructor(private readonly pool: Pool) {}",
			'  load() { return this.pool.query("SELECT 1"); }',
			"}",
		]);
		const graph = await analyzeProject(project);
		expect(hits(graph, "api/routes.py")).toEqual(["5 write network:database", "8 network network:services"]);
		expect(hits(graph, "src/repo.ts")).toEqual(["4 read network:database"]);
	});

	it("follows clients exported by other project files", async () => {
		await write("src/db.ts", [
			'import { Pool } from "pg";',
			"export const db = new Pool();",
			"export const helper = (value: string) => value.trim();",
		]);
		await write("src/prisma.ts", [
			'import { PrismaClient } from "@prisma/client";',
			"export default new PrismaClient();",
		]);
		await write("src/routes/orders.ts", [
			'import { db, helper } from "../db";',
			'import prisma from "../prisma";',
			'import * as data from "../db";',
			'await db.query("UPDATE orders SET paid = true");',
			'helper(" x ");',
			"await prisma.order.findMany();",
			'await data.db.query("SELECT 1");',
			"data.helper(value).split(',');",
		]);
		await write("app/db.py", ["import redis", "cache = redis.Redis()"]);
		await write("app/views.py", ["from .db import cache", 'cache.set("k", "v")']);
		const graph = await analyzeProject(project);
		expect(hits(graph, "src/routes/orders.ts")).toEqual([
			"4 write network:database",
			"6 read network:database",
			"7 read network:database",
		]);
		expect(hits(graph, "app/views.py")).toEqual(["2 write network:database"]);
		const routes = graph.files.find((file) => file.path === "src/routes/orders.ts")?.componentId;
		expect(graph.edges.find((edge) => edge.source === "network:database" && edge.target === routes)?.count).toBe(2);
	});

	it("recognizes servers created from known frameworks under any name", async () => {
		await write("src/http/server.ts", [
			'import { Hono } from "hono";',
			"const service = new Hono();",
			'service.get("/health", (c) => c.text("ok"));',
			"service.fetch(request);",
		]);
		await write("src/pages/api/orders.ts", [
			"export default async function handler(req, res) {",
			"  res.end();",
			"}",
		]);
		await write("src/app/orders/route.ts", [
			"export async function POST(request: Request) {",
			"  return request;",
			"}",
		]);
		await write("web/urls.py", [
			"from django.urls import path",
			"from . import views",
			'urlpatterns = [path("orders/", views.create)]',
		]);
		await write("svc/src/main.rs", [
			"use axum::Router;",
			"fn main() {",
			'    let app = Router::new().route("/", get(root));',
			"    axum::serve(listener, app);",
			"}",
		]);
		const graph = await analyzeProject(project);
		expect(hits(graph, "src/http/server.ts")).toEqual(["3 input network:clients"]);
		expect(hits(graph, "src/pages/api/orders.ts")).toEqual(["1 input network:clients"]);
		expect(hits(graph, "src/app/orders/route.ts")).toEqual(["1 input network:clients"]);
		expect(hits(graph, "web/urls.py")).toEqual(["3 input network:clients"]);
		expect(hits(graph, "svc/src/main.rs")).toEqual(["3 input network:clients", "4 input network:clients"]);
	});

	it("covers the catalog's databases, HTTP clients, queues and cloud SDKs", async () => {
		const cases: [string, string[], string][] = [
			[
				"a/mysql.ts",
				['import mysql from "mysql2/promise";', "const c = mysql.createPool({});", 'c.execute("DELETE FROM t");'],
				"write network:database",
			],
			[
				"a/mongoose.ts",
				['import mongoose from "mongoose";', 'const User = mongoose.model("User", schema);', "User.find({});"],
				"read network:database",
			],
			[
				"a/knex.ts",
				['import knex from "knex";', "const db = knex({});", 'db("users").where({ id }).first();'],
				"read network:database",
			],
			[
				"a/drizzle.ts",
				[
					'import { drizzle } from "drizzle-orm/node-postgres";',
					"const db = drizzle(pool);",
					"db.insert(users).values(row);",
				],
				"write network:database",
			],
			[
				"a/sqlite.ts",
				[
					'import Database from "better-sqlite3";',
					'const db = new Database("x.db");',
					'db.prepare("SELECT 1").get();',
				],
				"read host:database",
			],
			[
				"a/typeorm.ts",
				[
					'import { DataSource } from "typeorm";',
					"const source = new DataSource({});",
					"source.getRepository(User).save(user);",
				],
				"write network:database",
			],
			["a/got.ts", ['import got from "got";', 'got("https://example.invalid");'], "network network:services"],
			[
				"a/ky.ts",
				['import ky from "ky";', "const api = ky.create({});", 'api.get("x");'],
				"network network:services",
			],
			[
				"a/s3v2.js",
				['const AWS = require("aws-sdk");', "const s3 = new AWS.S3();", "s3.putObject(params).promise();"],
				"network network:services",
			],
			[
				"a/gcs.ts",
				[
					'import { Storage } from "@google-cloud/storage";',
					"const storage = new Storage();",
					'storage.bucket("b").file("f").save(data);',
				],
				"network network:services",
			],
			[
				"a/amqp.ts",
				[
					'import amqp from "amqplib";',
					"const conn = await amqp.connect(url);",
					"const ch = await conn.createChannel();",
					'ch.consume("q", handle);',
				],
				"read network:queues",
			],
			[
				"a/bull.ts",
				['import { Queue } from "bullmq";', 'const queue = new Queue("jobs");', "queue.add(job);"],
				"write network:queues",
			],
			[
				"b/pg.py",
				[
					"import psycopg2",
					"conn = psycopg2.connect(dsn)",
					"cur = conn.cursor()",
					'cur.execute("insert into t values (1)")',
				],
				"write network:database",
			],
			[
				"b/mongo.py",
				["from pymongo import MongoClient", "client = MongoClient()", "client.app.users.find_one({})"],
				"read network:database",
			],
			[
				"b/aiohttp.py",
				["import aiohttp", "session = aiohttp.ClientSession()", 'session.post("https://example.invalid")'],
				"network network:services",
			],
			[
				"b/urllib.py",
				["import urllib.request", 'urllib.request.urlopen("https://example.invalid")'],
				"network network:services",
			],
			[
				"b/kafka.py",
				["from kafka import KafkaProducer", "producer = KafkaProducer()", 'producer.send("t", b"x")'],
				"write network:queues",
			],
			[
				"c/src/main.rs",
				[
					"use rusqlite::Connection;",
					'let conn = Connection::open("x.db")?;',
					'conn.execute("INSERT INTO t VALUES (1)", [])?;',
				],
				"write host:database",
			],
		];
		for (const [path, lines] of cases) await write(path, lines);
		const graph = await analyzeProject(project);
		for (const [path, lines, expected] of cases)
			expect(hits(graph, path), path).toEqual([`${lines.length} ${expected}`]);
	});

	it("does not treat unrelated objects, local functions or non-client imports as I/O", async () => {
		await write("src/plain.ts", [
			'import { mkdir } from "node:fs/promises";',
			'import { S3Client } from "@aws-sdk/client-s3";',
			'import mongoose from "mongoose";',
			'import { format } from "./format";',
			"const cache = new Map<string, string>();",
			'cache.get("k");',
			"function open(name: string) { return name; }",
			'open("settings");',
			"const schema = new mongoose.Schema({ name: String });",
			"schema.index({ name: 1 });",
			'format("x").send();',
			"emitter.send(message);",
			"export const make = () => new S3Client({});",
		]);
		await write("src/format.ts", ["export function format(value: string) { return value; }"]);
		await write("tool/plain.py", [
			"import requests",
			"items = {}",
			'items.get("a")',
			"def get(url):",
			"    return url",
			'requests.exceptions.HTTPError("x")',
		]);
		const graph = await analyzeProject(project);
		expect(hits(graph, "src/plain.ts")).toEqual([]);
		expect(hits(graph, "tool/plain.py")).toEqual([]);
	});

	describe("cost on hostile source", () => {
		it("parses crafted imports, chains and assignments in linear time", async () => {
			const n = 128_000;
			const files: [string, string][] = [
				["src/clauses.ts", "import {import {".repeat(n / 16)],
				["src/sources.ts", 'from"x"'.repeat(n / 7)],
				["src/requires.ts", `${"a,".repeat(n / 4)}} = require("x")`],
				["src/members.ts", `import { Pool } from "pg";\nconst db = new Pool();\n${"db.a".repeat(n / 4)}(`],
				["src/calls.ts", `import { Pool } from "pg";\nconst db = new Pool();\n${"db.query(".repeat(n / 9)}`],
				["src/news.ts", "new ".repeat(n / 4)],
				["src/generics.ts", "a<".repeat(n / 2)],
				["src/assign.ts", "a = ".repeat(n / 4)],
				["src/annotations.ts", "a: ".repeat(n / 3)],
				["src/spaces.ts", `x${" ".repeat(n)}.y()`],
				[
					"src/lines.ts",
					`import { Pool } from "pg";\nconst db = new Pool();\n${"db.query(\n'INSERT'\n".repeat(n / 20)}`,
				],
				["tool/imports.py", `from x import (\n${"a,\n".repeat(n / 3)}`],
				["tool/import-lines.py", "from x import (\n".repeat(n / 16)],
				["tool/withs.py", "with a() as ".repeat(n / 12)],
				["crate/uses.rs", "use a use ".repeat(n / 10)],
				["crate/groups.rs", `use a::${"{".repeat(n / 2)};`],
				["crate/paths.rs", "a::".repeat(n / 3)],
			];
			for (const [path, content] of files) {
				await mkdir(dirname(join(project, path)), { recursive: true });
				await writeFile(join(project, path), content);
			}
			const started = performance.now();
			const graph = await analyzeProject(project);
			expect(performance.now() - started).toBeLessThan(2_000);
			expect(graph.project.fileCount).toBe(files.length);
		});
	});
});
