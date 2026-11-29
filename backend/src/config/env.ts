import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

const envSchema = z.object({
  PORT: z.coerce.number().int().min(1).max(65535).default(5000),
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  MONGODB_URI: z
    .string()
    .trim()
    .min(1, 'MONGODB_URI is required')
    .refine(
      (uri) => uri.startsWith('mongodb://') || uri.startsWith('mongodb+srv://'),
      'MONGODB_URI must be a valid MongoDB connection string',
    ),
  FIREBASE_PROJECT_ID: z.string().trim().optional().default(''),
  FIREBASE_CLIENT_EMAIL: z.string().trim().optional().default(''),
  FIREBASE_PRIVATE_KEY: z.string().trim().optional().default(''),
  FIREBASE_SERVICE_ACCOUNT: z.string().trim().optional().default(''),
  ALLOWED_ORIGINS: z
    .string()
    .trim()
    .default('http://localhost:3000,http://localhost:5000'),
  RATE_LIMIT_WINDOW_MS: z.coerce.number().int().positive().default(60_000),
  RATE_LIMIT_MAX: z.coerce.number().int().positive().default(100),
});

export type RawEnv = z.infer<typeof envSchema>;

export interface AppEnv extends RawEnv {
  allowedOrigins: string[];
}

export function parseEnv(input: Record<string, string | undefined>): AppEnv {
  const parsed = envSchema.parse(input);
  const allowedOrigins = parsed.ALLOWED_ORIGINS.split(',')
    .map((origin) => origin.trim())
    .filter((origin) => origin.length > 0);

  return {
    ...parsed,
    allowedOrigins,
  };
}

export function loadEnv(): AppEnv {
  return parseEnv(process.env);
}
