import dotenv from 'dotenv';
import { z } from 'zod';

dotenv.config();

function booleanFromEnv(defaultValue: boolean) {
  return z
    .union([
      z.boolean(),
      z.enum(['true', 'false']).transform((value) => value === 'true'),
    ])
    .default(defaultValue);
}

function extractMongoDatabaseName(uri: string): string | null {
  const match = uri.match(/^mongodb(?:\+srv)?:\/\/([^?#]*)/i);
  if (!match) return null;
  const authorityAndPath = match[1] ?? '';
  const slashIndex = authorityAndPath.indexOf('/');
  if (slashIndex === -1) return null;

  const rawDbSegment =
    authorityAndPath.slice(slashIndex + 1).split('/')[0] ?? '';
  const trimmed = rawDbSegment.trim();
  if (!trimmed) return null;

  try {
    return decodeURIComponent(trimmed).trim() || null;
  } catch {
    return trimmed;
  }
}

const envSchema = z
  .object({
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
    TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),
    VIRUSTOTAL_ENABLED: booleanFromEnv(false),
    VIRUSTOTAL_API_KEY: z.string().trim().optional().default(''),
    VIRUSTOTAL_ALLOW_SUBMIT: booleanFromEnv(false),
    VIRUSTOTAL_RPM_LIMIT: z.coerce.number().int().min(1).max(3).default(3),
    VIRUSTOTAL_DAILY_LIMIT: z.coerce.number().int().min(1).max(400).default(400),
    VIRUSTOTAL_CACHE_TTL_MS: z.coerce
      .number()
      .int()
      .min(1)
      .max(86_400_000)
      .default(900_000),
    GEMINI_ENABLED: booleanFromEnv(false),
    GEMINI_API_KEY: z.string().trim().optional().default(''),
    GEMINI_MODEL: z.string().trim().min(1).default('gemini-2.5-flash'),
    GROQ_ENABLED: booleanFromEnv(false),
    GROQ_API_KEY: z.string().trim().optional().default(''),
    GROQ_MODEL: z.string().trim().min(1).default('llama-3.3-70b-versatile'),
    AI_EXPLANATION_TIMEOUT_MS: z.coerce
      .number()
      .int()
      .min(500)
      .max(30_000)
      .default(8000),
  })
  .superRefine((data, ctx) => {
    if (data.NODE_ENV === 'production') {
      const dbName = extractMongoDatabaseName(data.MONGODB_URI);
      if (!dbName || dbName.toLowerCase() === 'test') {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ['MONGODB_URI'],
          message:
            'MONGODB_URI must specify a non-default database name in production (cannot be empty or "test")',
        });
      }
    }
    if (data.VIRUSTOTAL_ENABLED && !data.VIRUSTOTAL_API_KEY) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['VIRUSTOTAL_API_KEY'],
        message:
          'VIRUSTOTAL_API_KEY is required when VIRUSTOTAL_ENABLED is true',
      });
    }
    if (data.VIRUSTOTAL_RPM_LIMIT > data.VIRUSTOTAL_DAILY_LIMIT) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['VIRUSTOTAL_RPM_LIMIT'],
        message: 'VIRUSTOTAL_RPM_LIMIT cannot exceed VIRUSTOTAL_DAILY_LIMIT',
      });
    }
    if (data.GEMINI_ENABLED && !data.GEMINI_API_KEY) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['GEMINI_API_KEY'],
        message: 'GEMINI_API_KEY is required when GEMINI_ENABLED is true',
      });
    }
    if (data.GROQ_ENABLED && !data.GROQ_API_KEY) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['GROQ_API_KEY'],
        message: 'GROQ_API_KEY is required when GROQ_ENABLED is true',
      });
    }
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
