import { Kvm } from '@nats-io/kv';
import { connect, credsAuthenticator } from '@nats-io/transport-node';
import { startDoctorReplica } from './src/doctor-replica.js';

export { replicaHandler, startDoctorReplica } from './src/doctor-replica.js';
export const name = 'cloud-doctor-replica';
export const inject = ['llm'];

export function apply(ctx) {
  return startDoctorReplica(ctx, { Kvm, connect, credsAuthenticator });
}
