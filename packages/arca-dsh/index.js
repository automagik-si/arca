import Schema from '@deepseek-ai/schemastery';
import { createArcaClient } from './src/arca-client.js';
import { registerArcaTools } from './src/arca-tools.js';
import * as replica from './replica.js';

export const name = 'arca-dsh';

const absolutePath = () => Schema.string().required().pattern(/^\/[^\0]+$/);
export const Config = Schema.object({
  local: Schema.object({
    socketPath: absolutePath(),
    viewerTokenPath: absolutePath(),
  }).default(undefined),
  cloudDoctor: Schema.boolean().default(false),
});

const localDoctor = {
  name: 'arca-doctor-tools',
  inject: ['agents', 'tools'],
  apply(ctx, config) {
    registerArcaTools(ctx, createArcaClient(config));
  },
};

export function apply(ctx, { local, cloudDoctor } = {}) {
  if (local) ctx.plugin(localDoctor, local);
  if (cloudDoctor) ctx.plugin(replica);
}
