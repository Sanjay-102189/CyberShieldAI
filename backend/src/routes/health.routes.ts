import { Router } from 'express';
import {
  createReadinessHandler,
  getHealth,
} from '../controllers/health.controller.js';

export function createHealthRouter(checkDbReady?: () => boolean): Router {
  const healthRouter = Router();

  healthRouter.get('/health', getHealth);
  healthRouter.get('/health/ready', createReadinessHandler(checkDbReady));

  return healthRouter;
}
