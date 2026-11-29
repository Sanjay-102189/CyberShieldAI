import mongoose, { type Mongoose } from 'mongoose';

let inFlightConnection: Promise<Mongoose> | null = null;
let listenersRegistered = false;

interface ErrorLike {
  name?: string;
  code?: string | number;
  codeName?: string;
  syscall?: string;
  message?: string;
  cause?: ErrorLike;
  reason?: {
    type?: string;
    servers?: Map<string, { error?: ErrorLike }>;
  };
}

export interface SanitizedDatabaseErrorDetails {
  name: string;
  code?: string | number;
  codeName?: string;
  syscall?: string;
  message: string;
  cause?: {
    name?: string;
    code?: string | number;
    syscall?: string;
    message?: string;
  };
  topologyType?: string;
  serverErrors?: Array<{ name?: string; code?: string | number; message: string }>;
}

export function sanitizeErrorText(text: string): string {
  return text
    .replace(/mongodb(\+srv)?:\/\/[^\s"'`]+/gi, 'mongodb$1://<redacted>')
    .replace(/([a-zA-Z0-9._-]+):([^@\s]+)@/g, '<redacted>@');
}

export function extractDatabaseErrorDetails(
  err: unknown,
): SanitizedDatabaseErrorDetails {
  const e = (err ?? {}) as ErrorLike;

  const details: SanitizedDatabaseErrorDetails = {
    name: e.name ?? 'UnknownError',
    message: sanitizeErrorText(e.message ?? ''),
  };

  if (e.code !== undefined) details.code = e.code;
  if (e.codeName !== undefined) details.codeName = e.codeName;
  if (e.syscall !== undefined) details.syscall = e.syscall;

  if (e.cause) {
    details.cause = {
      name: e.cause.name,
      code: e.cause.code,
      syscall: e.cause.syscall,
      message: e.cause.message ? sanitizeErrorText(e.cause.message) : undefined,
    };
  }

  if (e.reason) {
    if (e.reason.type) details.topologyType = e.reason.type;
    if (e.reason.servers instanceof Map) {
      const serverErrors: Array<{
        name?: string;
        code?: string | number;
        message: string;
      }> = [];
      for (const desc of e.reason.servers.values()) {
        if (desc.error) {
          serverErrors.push({
            name: desc.error.name,
            code: desc.error.code,
            message: sanitizeErrorText(desc.error.message ?? ''),
          });
        }
      }
      if (serverErrors.length > 0) {
        details.serverErrors = serverErrors;
      }
    }
  }

  return details;
}

export function classifyDatabaseError(err: unknown): string {
  const details = extractDatabaseErrorDetails(err);
  const name = details.name;
  const code = details.code ?? details.cause?.code ?? '';
  const codeName = details.codeName ?? '';
  const syscall = details.syscall ?? details.cause?.syscall ?? '';
  const combinedMessage = [
    details.message,
    details.cause?.message ?? '',
    ...(details.serverErrors?.map((s) => s.message) ?? []),
  ].join(' ');

  if (
    name === 'MongoParseError' ||
    /invalid scheme|uri malformed|unescaped|invalid connection string/i.test(
      combinedMessage,
    )
  ) {
    return 'MongoDB connection failed: malformed URI (verify connection string format and URL-encoded password characters)';
  }

  if (
    code === 18 ||
    codeName === 'AuthenticationFailed' ||
    /authentication failed|bad auth/i.test(combinedMessage)
  ) {
    return 'MongoDB connection failed: authentication failed (verify database username, password, and auth database)';
  }

  const isDnsSyscall =
    syscall === 'querySrv' ||
    syscall === 'queryTxt' ||
    syscall === 'getaddrinfo';
  const isDnsCode =
    code === 'ENOTFOUND' ||
    code === 'EAI_AGAIN' ||
    code === 'ESERVFAIL' ||
    (code === 'EREFUSED' && isDnsSyscall);

  if (isDnsSyscall || isDnsCode) {
    return 'MongoDB connection failed: DNS/SRV resolution error (verify cluster hostname and DNS/network access)';
  }

  if (/tls|ssl|certificate|alert/i.test(combinedMessage)) {
    return 'MongoDB connection failed: TLS/SSL handshake error';
  }

  if (/ip.*whitelist|whitelist|not allowed to access/i.test(combinedMessage)) {
    return 'MongoDB connection failed: IP address not in Atlas allowlist (add your current public IP in Atlas Network Access)';
  }

  if (
    name === 'MongooseServerSelectionError' ||
    name === 'MongoServerSelectionError' ||
    name === 'MongoNetworkTimeoutError' ||
    code === 'ETIMEDOUT' ||
    code === 'ECONNREFUSED' ||
    /timed out|server selection/i.test(combinedMessage)
  ) {
    return 'MongoDB connection failed: server selection/connection timed out (verify Atlas Network Access IP allowlist, cluster status, and firewall on port 27017)';
  }

  return `MongoDB connection failed (${name})`;
}

function registerConnectionListeners(): void {
  if (listenersRegistered) return;
  listenersRegistered = true;

  mongoose.connection.on('connected', () => {
    console.info('MongoDB connection established');
  });

  mongoose.connection.on('disconnected', () => {
    console.warn('MongoDB connection closed');
  });

  mongoose.connection.on('error', (err: unknown) => {
    console.error(classifyDatabaseError(err));
  });
}

export function isDatabaseReady(): boolean {
  return mongoose.connection.readyState === 1;
}

export async function connectToDatabase(uri: string): Promise<Mongoose> {
  if (mongoose.connection.readyState === 1) {
    return mongoose;
  }

  if (inFlightConnection) {
    return inFlightConnection;
  }

  registerConnectionListeners();

  inFlightConnection = mongoose
    .connect(uri, {
      serverSelectionTimeoutMS: 5000,
      connectTimeoutMS: 10000,
      maxPoolSize: 10,
    })
    .catch((err: unknown) => {
      const safeMessage = classifyDatabaseError(err);
      const safeDetails = extractDatabaseErrorDetails(err);
      console.error(safeMessage, safeDetails);
      throw new Error(safeMessage);
    })
    .finally(() => {
      inFlightConnection = null;
    });

  return inFlightConnection;
}

export async function disconnectFromDatabase(): Promise<void> {
  if (mongoose.connection.readyState === 0) {
    return;
  }
  await mongoose.disconnect();
}
