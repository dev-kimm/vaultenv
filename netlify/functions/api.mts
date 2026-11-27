import type { Context } from '@netlify/functions';
import { handleApiRequest } from '../../src/server/routes.ts';

export default async (req: Request, context: Context): Promise<Response> => {
  return handleApiRequest(req, { ip: context.ip });
};
