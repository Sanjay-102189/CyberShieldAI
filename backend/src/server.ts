import type { Server } from 'node:http';
import { pathToFileURL } from 'node:url';
import {
  connectToDatabase,
  disconnectFromDatabase,
} from './config/database.js';
import { loadEnv, type AppEnv } from './config/env.js';
import { initializeFirebaseAdmin } from './config/firebase.js';
import { createApp } from './app.js';

export interface ServerDependencies {
  loadEnvFn?: () => AppEnv;
  connectDbFn?: (uri: string) => Promise<unknown>;
  disconnectDbFn?: () => Promise<void>;
  initFirebaseFn?: (env: AppEnv) => unknown;
  createAppFn?: typeof createApp;
}

export interface RunningServer {
  server: Server;
  shutdown: (signal: string) => Promise<void>;
}

export async function startServer(
  deps: ServerDependencies = {},
): Promise<RunningServer> {
  const getEnv = deps.loadEnvFn ?? loadEnv;
  const connectDb = deps.connectDbFn ?? connectToDatabase;
  const disconnectDb = deps.disconnectDbFn ?? disconnectFromDatabase;
  const initFirebase = deps.initFirebaseFn ?? initializeFirebaseAdmin;
  const buildApp = deps.createAppFn ?? createApp;

  const env = getEnv();

  initFirebase(env);
  await connectDb(env.MONGODB_URI);

  const app = buildApp(env);
  const server = await new Promise<Server>((resolve, reject) => {
    const httpServer = app.listen(env.PORT, () => resolve(httpServer));
    httpServer.once('error', reject);
  });

  console.info(`CyberShield AI backend listening on port ${env.PORT}`);

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.info(`Received ${signal}, shutting down gracefully...`);

    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    await disconnectDb();
  };

  return { server, shutdown };
}

const isEntryPoint =
  process.argv[1] !== undefined &&
  import.meta.url === pathToFileURL(process.argv[1]).href;

if (isEntryPoint) {
  startServer()
    .then(({ shutdown }) => {
      const handleSignal = (signal: string): void => {
        void shutdown(signal)
          .then(() => process.exit(0))
          .catch(() => process.exit(1));
      };
      process.once('SIGINT', () => handleSignal('SIGINT'));
      process.once('SIGTERM', () => handleSignal('SIGTERM'));
    })
    .catch((err: unknown) => {
      const message =
        err instanceof Error ? err.message : 'Backend startup failed';
      console.error(`Backend startup failed: ${message}`);
      process.exit(1);
    });
}
