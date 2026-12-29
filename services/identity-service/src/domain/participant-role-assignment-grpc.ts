import { createHash, timingSafeEqual, X509Certificate } from 'node:crypto';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';

import {
  signParticipantRoleAssignmentRequest,
  type SignParticipantRoleAssignmentRequest,
  type SignedParticipantRoleAssignment,
} from '../contracts/participant-role-assignment-rpc.js';
import { IdentityKernelError } from './identity-errors.js';

interface AuthorityService extends grpc.ServiceClientConstructor {
  readonly service: grpc.ServiceDefinition;
}

/** Only the pinned Participant-service certificate can reach the issuer port. */
export async function startParticipantRoleAssignmentGrpc(input: {
  protoPath: string;
  listen: string;
  clientCa: Buffer;
  serverCertificate: Buffer;
  serverPrivateKey: Buffer;
  participantCertificate: Buffer;
  signApproved(
    input: SignParticipantRoleAssignmentRequest,
  ): Promise<SignedParticipantRoleAssignment>;
}): Promise<grpc.Server> {
  const expectedPeerDigest = createHash('sha256')
    .update(new X509Certificate(input.participantCertificate).raw)
    .digest();
  const packages = grpc.loadPackageDefinition(protoLoader.loadSync(input.protoPath));
  const definition = (
    packages.openpc as unknown as {
      identity: { v1: { ParticipantRoleAssignmentAuthority: AuthorityService } };
    }
  ).identity.v1.ParticipantRoleAssignmentAuthority.service;
  const server = new grpc.Server();
  server.addService(definition, {
    SignApprovedAssignment: (
      call: grpc.ServerUnaryCall<unknown, SignedParticipantRoleAssignment>,
      callback: grpc.sendUnaryData<SignedParticipantRoleAssignment>,
    ) => {
      const certificate = call.getAuthContext().sslPeerCertificate?.raw;
      const peerDigest = certificate && createHash('sha256').update(certificate).digest();
      if (!peerDigest || !timingSafeEqual(peerDigest, expectedPeerDigest)) {
        callback({ code: grpc.status.UNAUTHENTICATED, message: 'Caller not authenticated' });
        return;
      }
      const parsed = signParticipantRoleAssignmentRequest.safeParse(call.request);
      if (!parsed.success) {
        callback({ code: grpc.status.INVALID_ARGUMENT, message: 'Invalid assignment request' });
        return;
      }
      void input.signApproved(parsed.data).then(
        (signed) => callback(null, signed),
        (error: unknown) => {
          process.stderr.write(
            `${JSON.stringify({
              boundary: 'participant_role_assignment_issuer',
              code: error instanceof IdentityKernelError ? error.code : 'UNAVAILABLE',
            })}\n`,
          );
          callback({ code: grpc.status.PERMISSION_DENIED, message: 'Assignment unavailable' });
        },
      );
    },
  });
  const credentials = grpc.ServerCredentials.createSsl(
    input.clientCa,
    [{ cert_chain: input.serverCertificate, private_key: input.serverPrivateKey }],
    true,
  );
  await new Promise<void>((resolve, reject) =>
    server.bindAsync(input.listen, credentials, (error) => (error ? reject(error) : resolve())),
  );
  return server;
}
