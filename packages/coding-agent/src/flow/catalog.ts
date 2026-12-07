/** Module catalog for the quick scanner: which imported modules and members perform which kind of I/O. */

/** The kind of a client object: what calls on it reach. */
export type ClientKind = "database" | "sqlite" | "http" | "cloud" | "queue" | "server";

/** The kind of I/O a module's calls perform. */
export type ModuleKind = ClientKind | "filesystem" | "process";

/** Source language family whose module names and member separators a catalog table uses. */
export type CatalogLanguage = "js" | "python" | "rust";

/**
 * What one module offers. Member paths are dot-separated and match the end of the called path, so `writeFile`
 * matches `fs.promises.writeFile` and `Client.new` matches `reqwest::blocking::Client::new`; `""` is the module
 * itself, as in `got(url)`. A `*` at the start or end of a path part matches any prefix or suffix of a name.
 */
export interface ModuleEntry {
	kind: ModuleKind;
	/** Members whose call is I/O of `kind`. */
	calls?: readonly string[];
	/** Of `calls`, the members that write (filesystem modules); the rest read. */
	writes?: readonly string[];
	/** Members whose call or construction returns a client of `kind`. */
	factories?: readonly string[];
	/** Members that already are a client of `kind`, such as Django's `connection`. */
	clients?: readonly string[];
}

/** A catalog hit: the module's entries and the member path after the matched module name. */
export interface ModuleMatch {
	entries: readonly ModuleEntry[];
	remainder: readonly string[];
}

const NODE_FS_READS = [
	"readFile",
	"readFileSync",
	"createReadStream",
	"readdir",
	"readdirSync",
	"opendir",
	"readJson",
	"readJSON",
	"readJsonSync",
];
const NODE_FS_WRITES = [
	"writeFile",
	"writeFileSync",
	"appendFile",
	"appendFileSync",
	"createWriteStream",
	"rename",
	"renameSync",
	"unlink",
	"unlinkSync",
	"mkdir",
	"mkdirSync",
	"mkdtemp",
	"rm",
	"rmSync",
	"rmdir",
	"rmdirSync",
	"copyFile",
	"copyFileSync",
	"cp",
	"cpSync",
	"symlink",
	"truncate",
	"outputFile",
	"outputJson",
	"writeJson",
	"writeJSON",
	"remove",
	"move",
	"copy",
	"emptyDir",
	"ensureDir",
	"ensureFile",
];
const NODE_FS: ModuleEntry = {
	kind: "filesystem",
	calls: [...NODE_FS_READS, ...NODE_FS_WRITES],
	writes: NODE_FS_WRITES,
};
const HTTP_METHODS = ["get", "post", "put", "patch", "delete", "head", "options", "request"];
const AWS_V2_SERVICES = [
	"S3",
	"DynamoDB",
	"DocumentClient",
	"SQS",
	"SNS",
	"Lambda",
	"Kinesis",
	"SES",
	"SecretsManager",
	"SSM",
	"CloudWatch",
	"EventBridge",
	"StepFunctions",
	"Firehose",
	"Athena",
	"STS",
];
const PYTHON_OS_WRITES = [
	"remove",
	"unlink",
	"rename",
	"renames",
	"replace",
	"makedirs",
	"mkdir",
	"rmdir",
	"removedirs",
	"symlink",
	"link",
	"chmod",
	"chown",
	"truncate",
];
const RUST_FS_WRITES = [
	"write",
	"rename",
	"remove_file",
	"remove_dir",
	"remove_dir_all",
	"create_dir",
	"create_dir_all",
	"copy",
	"File.create",
];
const RUST_FS: ModuleEntry = {
	kind: "filesystem",
	calls: ["read", "read_to_string", "read_dir", "File.open", ...RUST_FS_WRITES],
	writes: RUST_FS_WRITES,
};

/** Known modules per language. Keys ending in `*` match any module name with that prefix. */
const CATALOG: Readonly<Record<CatalogLanguage, Readonly<Record<string, readonly ModuleEntry[]>>>> = {
	js: {
		// Filesystem and processes
		fs: [NODE_FS],
		"fs/promises": [NODE_FS],
		"fs-extra": [NODE_FS],
		"graceful-fs": [NODE_FS],
		"original-fs": [NODE_FS],
		child_process: [
			{ kind: "process", calls: ["exec", "execSync", "execFile", "execFileSync", "spawn", "spawnSync", "fork"] },
		],
		execa: [
			{ kind: "process", calls: ["", "execa", "execaSync", "execaCommand", "execaCommandSync", "execaNode", "$"] },
		],
		"cross-spawn": [{ kind: "process", calls: ["", "sync"] }],
		// HTTP clients and Node servers
		http: [
			{ kind: "http", calls: ["request", "get"] },
			{ kind: "server", calls: ["createServer"], factories: ["createServer", "Server"] },
		],
		https: [
			{ kind: "http", calls: ["request", "get"] },
			{ kind: "server", calls: ["createServer"], factories: ["createServer", "Server"] },
		],
		http2: [
			{ kind: "http", calls: ["connect"] },
			{
				kind: "server",
				calls: ["createServer", "createSecureServer"],
				factories: ["createServer", "createSecureServer"],
			},
		],
		net: [
			{ kind: "http", calls: ["connect", "createConnection"] },
			{ kind: "server", calls: ["createServer"], factories: ["createServer", "Server"] },
		],
		undici: [
			{
				kind: "http",
				calls: ["fetch", "request", "stream", "connect"],
				factories: ["Client", "Pool", "Agent", "BalancedPool", "ProxyAgent"],
			},
		],
		"node-fetch": [{ kind: "http", calls: ["", "fetch"] }],
		"cross-fetch": [{ kind: "http", calls: ["", "fetch"] }],
		"isomorphic-fetch": [{ kind: "http", calls: [""] }],
		axios: [
			{ kind: "http", calls: ["", ...HTTP_METHODS, "postForm", "putForm", "patchForm"], factories: ["create"] },
		],
		got: [{ kind: "http", calls: ["", ...HTTP_METHODS, "stream", "paginate"], factories: ["extend"] }],
		ky: [{ kind: "http", calls: ["", ...HTTP_METHODS], factories: ["create", "extend"] }],
		superagent: [{ kind: "http", calls: [...HTTP_METHODS, "del"] }],
		ws: [
			{ kind: "http", factories: ["", "WebSocket"] },
			{ kind: "server", factories: ["Server", "WebSocketServer"] },
		],
		// Servers
		express: [{ kind: "server", factories: ["", "Router"] }],
		fastify: [{ kind: "server", factories: ["", "fastify"] }],
		koa: [{ kind: "server", factories: [""] }],
		"@koa/router": [{ kind: "server", factories: [""] }],
		"koa-router": [{ kind: "server", factories: [""] }],
		hono: [{ kind: "server", factories: ["Hono"] }],
		"@hono/node-server": [{ kind: "server", calls: ["serve"] }],
		"@hapi/hapi": [{ kind: "server", factories: ["server", "Server"] }],
		restify: [{ kind: "server", factories: ["createServer"] }],
		polka: [{ kind: "server", factories: [""] }],
		elysia: [{ kind: "server", factories: ["Elysia"] }],
		h3: [{ kind: "server", factories: ["createApp", "createRouter"] }],
		"@nestjs/core": [{ kind: "server", factories: ["NestFactory.create"] }],
		// Databases
		pg: [{ kind: "database", factories: ["Pool", "Client"] }],
		"pg-promise": [{ kind: "database", factories: [""] }],
		mysql: [{ kind: "database", factories: ["createConnection", "createPool", "createPoolCluster"] }],
		mysql2: [{ kind: "database", factories: ["createConnection", "createPool", "createPoolCluster"] }],
		mariadb: [{ kind: "database", factories: ["createConnection", "createPool"] }],
		mssql: [{ kind: "database", factories: ["connect", "ConnectionPool"] }],
		mongodb: [{ kind: "database", factories: ["MongoClient", "connect"] }],
		mongoose: [{ kind: "database", factories: ["connect", "createConnection", "model"], clients: ["connection"] }],
		redis: [{ kind: "database", factories: ["createClient", "createCluster"] }],
		ioredis: [{ kind: "database", factories: ["", "Redis", "Cluster"] }],
		"@prisma/client": [{ kind: "database", factories: ["PrismaClient"] }],
		knex: [{ kind: "database", factories: ["", "knex"] }],
		sequelize: [{ kind: "database", factories: ["Sequelize"] }],
		typeorm: [
			{
				kind: "database",
				factories: ["DataSource", "createConnection", "getConnection", "getRepository", "getManager"],
			},
		],
		"drizzle-orm": [{ kind: "database", factories: ["drizzle"] }],
		"@libsql/client": [{ kind: "database", factories: ["createClient"] }],
		"@neondatabase/serverless": [{ kind: "database", factories: ["neon", "Pool", "Client"] }],
		"@planetscale/database": [{ kind: "database", factories: ["connect", "Client"] }],
		"@supabase/supabase-js": [{ kind: "database", factories: ["createClient"] }],
		"better-sqlite3": [{ kind: "sqlite", factories: ["", "Database"] }],
		sqlite3: [{ kind: "sqlite", factories: ["Database"] }],
		sqlite: [{ kind: "sqlite", factories: ["open"] }],
		// Queues and cloud services
		"aws-sdk": [{ kind: "cloud", factories: AWS_V2_SERVICES }],
		"@aws-sdk/client-*": [{ kind: "cloud", factories: ["*Client"] }],
		"@aws-sdk/lib-dynamodb": [{ kind: "cloud", factories: ["*Client.from", "DynamoDBDocument.from"] }],
		"@google-cloud/*": [
			{
				kind: "cloud",
				factories: ["*Client", "Storage", "PubSub", "Firestore", "BigQuery", "Datastore", "Spanner", "Bigtable"],
			},
		],
		"@azure/*": [{ kind: "cloud", factories: ["*Client", "*Client.fromConnectionString"] }],
		openai: [{ kind: "cloud", factories: ["", "OpenAI", "AzureOpenAI"] }],
		"@anthropic-ai/sdk": [{ kind: "cloud", factories: ["", "Anthropic"] }],
		kafkajs: [{ kind: "queue", factories: ["Kafka"] }],
		amqplib: [{ kind: "queue", factories: ["connect"] }],
		"amqplib/callback_api": [{ kind: "queue", factories: ["connect"] }],
		bullmq: [{ kind: "queue", factories: ["Queue"] }],
		bull: [{ kind: "queue", factories: ["", "Queue"] }],
		nats: [{ kind: "queue", factories: ["connect"] }],
		mqtt: [{ kind: "queue", factories: ["connect", "connectAsync"] }],
	},
	python: {
		// Filesystem and processes
		os: [
			{
				kind: "filesystem",
				calls: [...PYTHON_OS_WRITES, "listdir", "scandir", "walk", "readlink"],
				writes: PYTHON_OS_WRITES,
			},
			{
				kind: "process",
				calls: [
					"system",
					"popen",
					"execv",
					"execve",
					"execvp",
					"execl",
					"execlp",
					"spawnv",
					"spawnl",
					"posix_spawn",
				],
			},
		],
		shutil: [
			{
				kind: "filesystem",
				calls: ["copy", "copy2", "copyfile", "copytree", "move", "rmtree", "make_archive", "unpack_archive"],
				writes: ["copy", "copy2", "copyfile", "copytree", "move", "rmtree", "make_archive", "unpack_archive"],
			},
		],
		subprocess: [
			{
				kind: "process",
				calls: ["run", "call", "Popen", "check_call", "check_output", "getoutput", "getstatusoutput"],
			},
		],
		asyncio: [{ kind: "process", calls: ["create_subprocess_exec", "create_subprocess_shell"] }],
		// HTTP clients
		requests: [{ kind: "http", calls: HTTP_METHODS, factories: ["Session", "session"] }],
		httpx: [{ kind: "http", calls: [...HTTP_METHODS, "stream"], factories: ["Client", "AsyncClient"] }],
		aiohttp: [
			{ kind: "http", calls: ["request"], factories: ["ClientSession"] },
			{ kind: "server", calls: ["web.run_app"], factories: ["web.Application", "web.RouteTableDef"] },
		],
		"urllib.request": [{ kind: "http", calls: ["urlopen", "urlretrieve"] }],
		urllib3: [
			{
				kind: "http",
				calls: ["request"],
				factories: ["PoolManager", "HTTPConnectionPool", "HTTPSConnectionPool", "ProxyManager"],
			},
		],
		"http.client": [{ kind: "http", factories: ["HTTPConnection", "HTTPSConnection"] }],
		// Servers
		flask: [{ kind: "server", factories: ["Flask", "Blueprint"] }],
		fastapi: [{ kind: "server", factories: ["FastAPI", "APIRouter"] }],
		starlette: [{ kind: "server", factories: ["Starlette", "Router"] }],
		sanic: [{ kind: "server", factories: ["Sanic", "Blueprint"] }],
		"django.urls": [{ kind: "server", calls: ["path", "re_path"] }],
		"django.conf.urls": [{ kind: "server", calls: ["url"] }],
		// Databases
		sqlite3: [{ kind: "sqlite", factories: ["connect"] }],
		aiosqlite: [{ kind: "sqlite", factories: ["connect"] }],
		psycopg2: [{ kind: "database", factories: ["connect", "*ConnectionPool"] }],
		psycopg: [{ kind: "database", factories: ["connect", "*ConnectionPool"] }],
		psycopg_pool: [{ kind: "database", factories: ["*ConnectionPool"] }],
		asyncpg: [{ kind: "database", factories: ["connect", "create_pool"] }],
		pymysql: [{ kind: "database", factories: ["connect"] }],
		MySQLdb: [{ kind: "database", factories: ["connect"] }],
		"mysql.connector": [{ kind: "database", factories: ["connect"] }],
		sqlalchemy: [
			{
				kind: "database",
				factories: [
					"create_engine",
					"create_async_engine",
					"Session",
					"AsyncSession",
					"sessionmaker",
					"async_sessionmaker",
					"scoped_session",
				],
			},
		],
		pymongo: [{ kind: "database", factories: ["MongoClient"] }],
		motor: [{ kind: "database", factories: ["AsyncIOMotorClient"] }],
		redis: [{ kind: "database", factories: ["Redis", "StrictRedis", "from_url"] }],
		"django.db": [{ kind: "database", clients: ["connection", "connections"] }],
		// Queues and cloud services
		boto3: [{ kind: "cloud", factories: ["client", "resource", "Session"] }],
		"google.cloud": [{ kind: "cloud", factories: ["*Client"] }],
		azure: [{ kind: "cloud", factories: ["*Client", "*Client.from_connection_string"] }],
		openai: [{ kind: "cloud", factories: ["OpenAI", "AsyncOpenAI"] }],
		anthropic: [{ kind: "cloud", factories: ["Anthropic", "AsyncAnthropic"] }],
		kafka: [{ kind: "queue", factories: ["KafkaProducer", "KafkaConsumer"] }],
		confluent_kafka: [{ kind: "queue", factories: ["Producer", "Consumer"] }],
		pika: [{ kind: "queue", factories: ["BlockingConnection", "SelectConnection"] }],
		celery: [{ kind: "queue", factories: ["Celery"] }],
	},
	rust: {
		"std.fs": [RUST_FS],
		"tokio.fs": [RUST_FS],
		"async_std.fs": [RUST_FS],
		"std.process": [{ kind: "process", calls: ["Command.new"] }],
		"tokio.process": [{ kind: "process", calls: ["Command.new"] }],
		"std.net": [
			{ kind: "server", calls: ["TcpListener.bind", "UdpSocket.bind"] },
			{ kind: "http", calls: ["TcpStream.connect"] },
		],
		"tokio.net": [
			{ kind: "server", calls: ["TcpListener.bind", "UdpSocket.bind"] },
			{ kind: "http", calls: ["TcpStream.connect"] },
		],
		reqwest: [{ kind: "http", calls: ["get"], factories: ["Client.new", "Client.builder", "ClientBuilder.new"] }],
		ureq: [{ kind: "http", calls: ["get", "post", "put", "delete", "request"], factories: ["agent", "Agent.new"] }],
		hyper: [
			{ kind: "http", factories: ["Client.new", "Client.builder"] },
			{ kind: "server", factories: ["Server.bind"] },
		],
		axum: [{ kind: "server", calls: ["serve"], factories: ["Router.new"] }],
		actix_web: [
			{
				kind: "server",
				calls: ["get", "post", "put", "patch", "delete", "route"],
				factories: ["HttpServer.new", "App.new"],
			},
		],
		warp: [{ kind: "server", calls: ["serve"] }],
		sqlx: [
			{
				kind: "database",
				calls: ["query", "query_as", "query_scalar", "query_with"],
				factories: ["*Pool.connect", "*Pool.connect_lazy", "*PoolOptions.new", "*Connection.connect"],
			},
		],
		diesel: [
			{
				kind: "database",
				calls: ["insert_into", "update", "delete", "replace_into", "sql_query"],
				factories: ["*Connection.establish"],
			},
		],
		rusqlite: [{ kind: "sqlite", factories: ["Connection.open", "Connection.open_in_memory"] }],
		tokio_postgres: [{ kind: "database", factories: ["connect", "Client.connect"] }],
		postgres: [{ kind: "database", factories: ["Client.connect"] }],
		redis: [{ kind: "database", factories: ["Client.open"] }],
		mongodb: [{ kind: "database", factories: ["Client.with_uri_str", "Client.with_options"] }],
		"aws_sdk_*": [{ kind: "cloud", factories: ["Client.new", "Client.from_conf"] }],
		lapin: [{ kind: "queue", factories: ["Connection.connect"] }],
	},
};

/** Client methods that return another client of the same kind: `conn.cursor()`, `db.collection("x")`. */
export const DERIVED_CLIENT_METHODS: ReadonlySet<string> = new Set([
	"cursor",
	"collection",
	"db",
	"database",
	"model",
	"define",
	"getRepository",
	"getCustomRepository",
	"getMongoRepository",
	"createQueryRunner",
	"table",
	"Table",
	"bucket",
	"Bucket",
	"file",
	"blob",
	"topic",
	"subscription",
	"queue",
	"Queue",
	"channel",
	"createChannel",
	"create_channel",
	"producer",
	"consumer",
	"connect",
	"getConnection",
	"get_connection",
	"get_async_connection",
	"get_multiplexed_async_connection",
	"acquire",
	"begin",
	"session",
	"Session",
	"client",
	"resource",
	"pool",
	"duplicate",
	"pipeline",
	"multi",
	"doc",
	"ref",
	"Object",
	"builder",
	"build",
]);

/** Calls that pass their receiver's value through: promise adapters and Rust result unwrapping. */
export const TRANSPARENT_METHODS: ReadonlySet<string> = new Set([
	"promise",
	"then",
	"catch",
	"finally",
	"unwrap",
	"expect",
	"clone",
	"as_ref",
	"borrow",
	"lock",
]);

/** Client methods that manage the connection rather than read or write data. */
export const LIFECYCLE_METHODS: ReadonlySet<string> = new Set([
	"on",
	"once",
	"off",
	"end",
	"close",
	"quit",
	"disconnect",
	"release",
	"emit",
	"addListener",
	"removeListener",
	"removeAllListeners",
	"setMaxListeners",
	"ping",
	"commit",
	"rollback",
	"$connect",
	"$disconnect",
	"$on",
	"$use",
	"$extends",
	"toString",
	"unref",
	"ref",
	"dispose",
]);

/** HTTP client methods that send a request. */
export const HTTP_CLIENT_METHODS: ReadonlySet<string> = new Set([
	...HTTP_METHODS,
	"fetch",
	"send",
	"stream",
	"urlopen",
	"execute",
	"dispatch",
	"del",
	"postForm",
	"putForm",
	"patchForm",
]);

/** Server and router methods that register routes or accept connections. */
export const SERVER_METHODS: ReadonlySet<string> = new Set([
	"get",
	"post",
	"put",
	"patch",
	"delete",
	"options",
	"head",
	"all",
	"route",
	"listen",
	"bind",
	"serve",
	"run",
	"mount",
	"add_url_rule",
	"add_api_route",
	"api_route",
	"websocket",
	"ws",
]);

/** Database method names that write; other data methods read. */
export const DATABASE_WRITE_METHOD =
	/^(?:insert|update|delete|remove|create|upsert|save|set|put|write|replace|incr|decr|expire|del|hset|hdel|hmset|lpush|rpush|sadd|srem|zadd|zrem|publish|bulk|drop|truncate|destroy|increment|decrement|persist|merge|append|executemany|add|store|mset|setex|unlink|xadd)/i;
/** Queue method names that publish or consume messages. */
export const QUEUE_WRITE_METHOD = /send|publish|produce|enqueue|^add|^put/i;
export const QUEUE_READ_METHOD = /consume|subscribe|receive|poll|^run$|^get|^process$/i;

/** Python attribute names that mark a model manager, as in Django's `Order.objects.filter(...)`. */
export const PYTHON_MANAGER_ATTRIBUTES: Readonly<Record<string, ClientKind>> = { objects: "database" };

/** The longest module prefix of `path` (module name first, then members) known to the catalog. */
export function lookupModule(language: CatalogLanguage, path: readonly string[]): ModuleMatch | undefined {
	const table = CATALOG[language];
	if (language === "js") {
		const specifier = (path[0] ?? "").replace(/^node:/, "");
		const entries =
			table[specifier] ?? table[packageName(specifier)] ?? wildcardEntries(language, packageName(specifier));
		return entries ? { entries, remainder: path.slice(1) } : undefined;
	}
	for (let length = Math.min(path.length, 4); length > 0; length--) {
		const key = path.slice(0, length).join(".");
		const entries = table[key] ?? (length === 1 ? wildcardEntries(language, key) : undefined);
		if (entries) return { entries, remainder: path.slice(length) };
	}
	return undefined;
}

/** Whether `remainder` ends with one of the member paths in `patterns`. */
export function matchesMember(patterns: readonly string[] | undefined, remainder: readonly string[]): boolean {
	if (!patterns) return false;
	for (const pattern of patterns) {
		if (pattern === "") {
			if (remainder.length === 0) return true;
			continue;
		}
		const parts = pattern.split(".");
		if (parts.length > remainder.length) continue;
		const offset = remainder.length - parts.length;
		if (parts.every((part, index) => matchesName(part, remainder[offset + index] ?? ""))) return true;
	}
	return false;
}

/** The client kind of an entry, or undefined for filesystem and process modules, which have no clients. */
export function entryClientKind(entry: ModuleEntry): ClientKind | undefined {
	return entry.kind === "filesystem" || entry.kind === "process" ? undefined : entry.kind;
}

/** Whether a Rust path root such as `reqwest` or `std` names a catalog module without a `use`. */
export function isRustCrateRoot(name: string): boolean {
	return RUST_ROOTS.has(name) || wildcardEntries("rust", name) !== undefined;
}

const RUST_ROOTS = new Set(Object.keys(CATALOG.rust).map((key) => key.split(".")[0] ?? key));

function packageName(specifier: string): string {
	const parts = specifier.split("/");
	return specifier.startsWith("@") ? parts.slice(0, 2).join("/") : (parts[0] ?? "");
}

const WILDCARD_KEYS: Readonly<Record<CatalogLanguage, readonly string[]>> = {
	js: Object.keys(CATALOG.js).filter((key) => key.endsWith("*")),
	python: Object.keys(CATALOG.python).filter((key) => key.endsWith("*")),
	rust: Object.keys(CATALOG.rust).filter((key) => key.endsWith("*")),
};

function wildcardEntries(language: CatalogLanguage, name: string): readonly ModuleEntry[] | undefined {
	const key = WILDCARD_KEYS[language].find((candidate) => name.startsWith(candidate.slice(0, -1)));
	return key ? CATALOG[language][key] : undefined;
}

function matchesName(pattern: string, name: string): boolean {
	if (pattern.startsWith("*")) return name.endsWith(pattern.slice(1));
	if (pattern.endsWith("*")) return name.startsWith(pattern.slice(0, -1));
	return pattern === name;
}
