import { ArcaError } from './arca-client.js';

const reads = {
  arca_status: 'Read the node status and version.',
  watch_report: 'List instances and their state by project.',
  postgres_list: 'List databases managed by Arca.',
  node_metrics: 'Read CPU, memory, disk, GPU and network metrics.',
  alerts_list: 'Read current and recently resolved alerts.',
  plan_list: 'List changes waiting for approval.',
  journal_list: 'Read recent effects in order of sequence number.',
  service_list: 'List managed services and their state.',
  storage_list: 'List disks and storage pools.',
  snapshot_list: 'List snapshots and their sources.',
  tenant_list: 'List tenants and their resource use.',
  tenant_status: 'Read one tenant’s limits and resource use.',
  tenant_usage: 'Read one tenant’s instance resource use.',
  function_list: 'List functions and their newest runs.',
  function_runs: 'Read runs of one function by name.',
};

export const READ_TOOLS = Object.freeze(Object.keys(reads));
export const PROPOSE_TOOL = 'arca_propose';
export const PROPOSE_ACTIONS = Object.freeze([
  'service_create', 'service_remove', 'service_import', 'service_release',
  'service_publish', 'service_unpublish', 'service_connect', 'service_disconnect',
  'postgres_create', 'gpu_attach', 'gpu_detach', 'storage_add', 'snapshot_create', 'snapshot_delete',
  'instance_start', 'instance_stop', 'instance_restart', 'tenant_create', 'tenant_remove',
  'deploy_remove', 'function_create', 'function_remove',
]);

const DENIAL = 'The Arca Doctor can only read Arca data or record proposals.';
const RESULT_CHARS = 16_000;
const TENANT_ID = { type: 'string', pattern: '^[a-z2-7]{8}$' };
const readSchemas = {
  tenant_status: { properties: { id: TENANT_ID }, required: ['id'] },
  tenant_usage: { properties: { id: TENANT_ID }, required: ['id'] },
  journal_list: { properties: {
    after: { type: 'integer', minimum: 0 },
    limit: { type: 'integer', minimum: 1, maximum: 500 },
  } },
  function_runs: {
    properties: {
      name: { type: 'string' },
      limit: { type: 'integer', minimum: 1, maximum: 100 },
      run: { type: 'string', pattern: '^fr-[0-9]{1,16}-[0-9]{1,12}$' },
    },
    required: ['name'],
  },
};

function truncate(text, max) {
  return text.length <= max ? text : `${text.slice(0, max - 1).toWellFormed()}…`;
}

function render(value) {
  const { untrusted, ...data } = value;
  const note = typeof untrusted === 'string' ? `${truncate(untrusted, 1000)}\n` : '';
  const payload = Array.isArray(value) ? value : data;
  return [{ type: 'text', text: note + truncate(JSON.stringify(payload), RESULT_CHARS - note.length) }];
}

function definition(name, description, schema, execute) {
  return {
    name,
    description,
    parameters: { type: 'object', properties: {}, additionalProperties: false, ...schema },
    output: { schema: {}, render: (_args, value) => render(value) },
    timeoutMs: 10_000,
    isConcurrencySafe: () => name !== PROPOSE_TOOL,
    execute,
  };
}

async function callArca(client, name, args, signal) {
  try {
    return await client.call(name, args, signal);
  } catch (error) {
    throw new Error(error instanceof ArcaError ? new ArcaError(error.code).message : 'Arca request failed.');
  }
}

export function createReadTools(client) {
  return READ_TOOLS.map(name => {
    const schema = readSchemas[name];
    return definition(name, reads[name], schema, (args = {}, exec = {}) => {
      const keys = Object.keys(schema?.properties ?? {});
      const input = Object.fromEntries(keys.filter(key => Object.hasOwn(args, key)).map(key => [key, args[key]]));
      return callArca(client, name, input, exec.signal);
    });
  });
}

export function createProposeTool(client) {
  return definition(PROPOSE_TOOL, 'Record a proposed change for the owner to approve. The proposal does not apply the change.', {
    properties: {
      action: { type: 'string', enum: [...PROPOSE_ACTIONS] },
      args: { type: 'object', description: 'Arguments for the selected Arca action.' },
    },
    required: ['action', 'args'],
  }, async (input, exec = {}) => {
    const { action, args } = input ?? {};
    if (!PROPOSE_ACTIONS.includes(action)) throw new Error('That action cannot be proposed.');
    if (!args || typeof args !== 'object' || Array.isArray(args)) throw new Error('The action requires an arguments object.');
    // Arca supplies the configured database image.
    const payload = { ...args };
    if (action === 'postgres_create') delete payload.image;
    const value = await callArca(client, 'action_propose', { action, args: payload }, exec.signal);
    if (typeof value?.id !== 'string' || !/^act-[0-9a-f]{12}$/.test(value.id)) {
      throw new Error('Arca did not return a waiting proposal.');
    }
    return value;
  });
}

export function registerArcaTools(ctx, client) {
  const definitions = [...createReadTools(client), createProposeTool(client)];
  const tools = new Map(definitions.map(tool => [tool.name, tool]));
  const guard = exec => {
    const tool = tools.get(exec?.name);
    // Check the admitted definition, including calls from a cached model step.
    if (!tool || ctx.tools.get(exec.name, exec.agent, exec.toolSet) !== tool) return DENIAL;
    return undefined;
  };
  ctx.tools.guard(guard);
  ctx.on('tools/pre-execute', async (exec, next) => {
    const reason = guard(exec);
    return reason ? { kind: 'deny', reason } : next();
  });
  for (const tool of definitions) ctx.tools.register(tool);
  const restrictions = new Map();
  const restrict = agent => {
    if (restrictions.has(agent)) return;
    restrictions.set(agent, agent.ctx.tools.restrict({ allow: [...tools.keys()] }));
  };
  const release = agent => {
    restrictions.get(agent)?.();
    restrictions.delete(agent);
  };
  ctx.effect(() => () => { for (const agent of restrictions.keys()) release(agent); });
  ctx.on('agent/disposed', ({ agent }) => { release(agent); });
  for (const agent of ctx.agents.list()) restrict(agent);
  ctx.on('agent/created', ({ agent }) => { restrict(agent); });
}
