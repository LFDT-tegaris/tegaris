import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';

import type {
  SignParticipantRoleAssignmentRequest,
  SignedParticipantRoleAssignment,
} from '../../../identity-service/src/contracts/participant-role-assignment-rpc.js';

interface AuthorityClient extends grpc.Client {
  signApprovedAssignment(
    request: SignParticipantRoleAssignmentRequest,
    options: grpc.CallOptions,
    callback: (error: grpc.ServiceError | null, response?: SignedParticipantRoleAssignment) => void,
  ): grpc.ClientUnaryCall;
}

interface AuthorityClientConstructor {
  new (address: string, credentials: grpc.ChannelCredentials): AuthorityClient;
}

/** The client holds only transport credentials and never receives a signing key. */
export function createParticipantRoleAssignmentClient(input: {
  protoPath: string;
  address: string;
  serverCa: Buffer;
  clientCertificate: Buffer;
  clientPrivateKey: Buffer;
  timeoutMs: number;
}) {
  const packages = grpc.loadPackageDefinition(protoLoader.loadSync(input.protoPath));
  const Service = (
    packages.openpc as unknown as {
      identity: { v1: { ParticipantRoleAssignmentAuthority: AuthorityClientConstructor } };
    }
  ).identity.v1.ParticipantRoleAssignmentAuthority;
  const client = new Service(
    input.address,
    grpc.credentials.createSsl(input.serverCa, input.clientPrivateKey, input.clientCertificate),
  );
  return {
    signApproved(request: SignParticipantRoleAssignmentRequest) {
      return new Promise<SignedParticipantRoleAssignment>((resolve, reject) => {
        client.signApprovedAssignment(
          request,
          { deadline: Date.now() + input.timeoutMs },
          (error, result) => {
            if (error) {
              process.stderr.write(
                `${JSON.stringify({ boundary: 'participant_role_assignment_transport', grpcStatus: error.code })}\n`,
              );
            }
            if (
              error ||
              !result ||
              !Buffer.isBuffer(result.semanticCbor) ||
              !Buffer.isBuffer(result.coseSign1) ||
              !Buffer.isBuffer(result.signerKeyDigest) ||
              result.signerKeyDigest.length !== 32 ||
              result.semanticCbor.length === 0 ||
              result.coseSign1.length === 0
            ) {
              reject(new Error('Participant role-assignment issuer unavailable'));
              return;
            }
            resolve(result);
          },
        );
      });
    },
    close: () => client.close(),
  };
}
