import { homedir } from 'node:os';
import { chmodSync, copyFileSync, cpSync, mkdirSync, readdirSync, rmSync, statSync } from 'node:fs';
import { basename, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  assertPrivateRoot,
  repositoryRoot,
  run,
  sha256File,
} from './i04-local-overlay-support.mjs';

const runtimeDirectory = fileURLToPath(new URL('.', import.meta.url));
const ubuntuDigest = 'sha256:33ceb71981b602c1a7443a53469e4dba065f7503eab3078a2d7a57a2ab987517';
const nodePath = `${homedir()}/.nvm/versions/node/v24.19.0/bin/node`;
const nodeInclude = `${homedir()}/.nvm/versions/node/v24.19.0/include/node`;
const opensslPath = '/usr/bin/openssl';
const libcryptoPath = '/usr/lib/x86_64-linux-gnu/libcrypto.so.3';
const expectPackageRoot =
  join(import.meta.dirname, '../../../../Agents/tmp/i04-gate2-r3-expect-packages');
const expectPackageDigests = {
  'expect_5.45.4-3_amd64.deb': 'c674010c394cbd3a40fe0635fd4a660c95c5faf5bda29b74d15be3866a1d93f3',
  'libtcl8.6_8.6.14+dfsg-1build1_amd64.deb':
    '7534eb825f6317514d747ce53b4d6c23bf24df1dc1785f9599610ece5515e685',
  'tcl-expect_5.45.4-3_amd64.deb':
    '622bac80cc9e896dcef94f191103cb1ce36ff7ce6e819ca8e3d31716cb2085b8',
  'tcl8.6_8.6.14+dfsg-1build1_amd64.deb':
    'c262c559f67f37a150376c164642f63519469ed288559257f7502aae5448748c',
  'tzdata_2026c-0ubuntu0.24.04.1_all.deb':
    'ef12c9ef81905b5ac558504b2f8c20da9be5f28861020b3fb5e8b15fb3fae2f6',
};
const provisionerImage = 'openpc/i04-custody-provisioner:r8-length-delimited';
const signerImage = 'openpc/i04-custody-signer:r8-length-delimited';
const harnessImage = 'openpc/i04-custody-harness:r8-length-delimited';

function copy(path, destination) {
  copyFileSync(path, destination);
  chmodSync(destination, statSync(path).mode & 0o777);
}

function runtimeLibraries(toolRoot) {
  const targets = [
    join(toolRoot, 'usr/bin/pkcs11-tool'),
    join(toolRoot, 'usr/lib/x86_64-linux-gnu/libopensc.so.11.0.0'),
  ];
  const environment = { LD_LIBRARY_PATH: join(toolRoot, 'usr/lib/x86_64-linux-gnu') };
  const libraries = new Set();
  for (const target of targets) {
    const output = run('ldd', [target], { env: environment }).stdout;
    for (const line of output.split('\n')) {
      for (const match of line.matchAll(/(?:=>\s+)?(\/[^\s(]+)/g)) {
        if (!match[1].startsWith(toolRoot)) libraries.add(match[1]);
      }
    }
  }
  return [...libraries].sort();
}

function populateCommonContext(context, toolRoot) {
  mkdirSync(context, { mode: 0o700, recursive: true });
  copy(nodePath, join(context, 'node'));
  copy(libcryptoPath, join(context, 'libcrypto.so.3'));
  cpSync(toolRoot, join(context, 'toolroot'), { recursive: true, verbatimSymlinks: true });
  const librariesDirectory = join(context, 'runtime-libs');
  mkdirSync(librariesDirectory, { mode: 0o700 });
  for (const library of runtimeLibraries(toolRoot)) {
    copy(library, join(librariesDirectory, basename(library)));
  }
}

function inspectImage(image) {
  const inspection = JSON.parse(run('docker', ['image', 'inspect', image]).stdout)[0];
  return {
    reference: image,
    imageId: inspection.Id,
    configuredUser: inspection.Config.User,
    baseImage: `ubuntu@${ubuntuDigest}`,
  };
}

export function buildCustodyImages(privateRootInput, toolRootInput) {
  const privateRoot = assertPrivateRoot(privateRootInput);
  const toolRoot = assertPrivateRoot(toolRootInput, 'OPENPC_I04_PKCS11_TOOL_ROOT');
  const buildRoot = join(privateRoot, 'image-build');
  rmSync(buildRoot, { force: true, recursive: true });
  mkdirSync(buildRoot, { mode: 0o700 });
  const signerContext = join(buildRoot, 'signer');
  const provisionerContext = join(buildRoot, 'provisioner');
  const harnessContext = join(buildRoot, 'harness');
  populateCommonContext(signerContext, toolRoot);
  populateCommonContext(provisionerContext, toolRoot);
  mkdirSync(harnessContext, { mode: 0o700 });
  copy(nodePath, join(harnessContext, 'node'));

  for (const file of [
    'i04-local-overlay-support.mjs',
    'i04-pkcs11-custody-service.mjs',
    'i04-softhsm2.conf',
  ]) {
    copy(join(runtimeDirectory, file), join(signerContext, file));
  }
  for (const file of [
    'i04-local-overlay-support.mjs',
    'i04-pkcs11-provisioner.mjs',
    'i04-pkcs11-expect.tcl',
    'i04-softhsm2.conf',
  ])
    copy(join(runtimeDirectory, file), join(provisionerContext, file));
  copy(
    join(repositoryRoot, 'config/qualification/i04-local/local-assertion.json'),
    join(signerContext, 'local-assertion.json'),
  );
  copy(join(runtimeDirectory, 'i04-custody-signer.Dockerfile'), join(signerContext, 'Dockerfile'));
  copy(
    join(runtimeDirectory, 'i04-custody-provisioner.Dockerfile'),
    join(provisionerContext, 'Dockerfile'),
  );
  const helperSource = join(runtimeDirectory, 'i04-pkcs11-fixed-helper.c');
  const helperBinary = join(provisionerContext, 'i04-pkcs11-provisioner');
  run('cc', [
    '-std=c17',
    '-O2',
    '-Wall',
    '-Wextra',
    '-Werror',
    '-Wno-deprecated-declarations',
    '-fstack-protector-strong',
    '-D_FORTIFY_SOURCE=3',
    '-fPIE',
    '-pie',
    helperSource,
    '-o',
    helperBinary,
    '-lcrypto',
    '-lssl',
  ]);
  chmodSync(helperBinary, 0o755);
  const nativeBinary = join(signerContext, 'i04-pkcs11-purpose-signer.node');
  run('cc', [
    '-std=c17',
    '-O2',
    '-Wall',
    '-Wextra',
    '-Werror',
    '-Wno-deprecated-declarations',
    '-fstack-protector-strong',
    '-D_FORTIFY_SOURCE=3',
    '-fPIC',
    '-shared',
    '-DNODE_GYP_MODULE_NAME=i04_pkcs11_purpose_signer',
    '-I',
    nodeInclude,
    join(runtimeDirectory, 'i04-pkcs11-purpose-signer.c'),
    '-o',
    nativeBinary,
    '-lcrypto',
    '-ldl',
  ]);
  chmodSync(nativeBinary, 0o755);
  const expectPackages = join(provisionerContext, 'expect-packages');
  mkdirSync(expectPackages, { mode: 0o700 });
  for (const [file, digest] of Object.entries(expectPackageDigests)) {
    const source = join(expectPackageRoot, file);
    if (sha256File(source) !== digest) throw new Error(`Expect package digest mismatch: ${file}`);
    copy(source, join(expectPackages, file));
  }
  for (const file of ['i04-local-overlay-support.mjs', 'i04-pkcs11-boundary.mjs']) {
    copy(join(runtimeDirectory, file), join(harnessContext, file));
  }
  copy(
    join(runtimeDirectory, 'i04-custody-harness.Dockerfile'),
    join(harnessContext, 'Dockerfile'),
  );

  run(
    'docker',
    ['build', '--provenance=false', '--no-cache', '-t', provisionerImage, provisionerContext],
    {
      timeout: 300_000,
    },
  );
  run('docker', ['build', '--provenance=false', '--no-cache', '-t', signerImage, signerContext], {
    timeout: 300_000,
  });
  run('docker', ['build', '--provenance=false', '--no-cache', '-t', harnessImage, harnessContext], {
    timeout: 300_000,
  });
  run('minikube', ['image', 'load', provisionerImage], { timeout: 300_000 });
  run('minikube', ['image', 'load', signerImage], { timeout: 300_000 });
  run('minikube', ['image', 'load', harnessImage], { timeout: 300_000 });

  const runtimeLibraryDigests = Object.fromEntries(
    readdirSync(join(provisionerContext, 'runtime-libs'))
      .sort()
      .map((file) => [file, sha256File(join(provisionerContext, 'runtime-libs', file))]),
  );
  return {
    baseImage: `ubuntu@${ubuntuDigest}`,
    buildContextRoot: buildRoot,
    expectPackages: expectPackageDigests,
    harness: inspectImage(harnessImage),
    node: { version: run(nodePath, ['--version']).stdout, sha256: sha256File(nodePath) },
    openssl: { version: run(opensslPath, ['version']).stdout, sha256: sha256File(opensslPath) },
    expectDriverSha256: sha256File(join(provisionerContext, 'i04-pkcs11-expect.tcl')),
    provisionerBinarySha256: sha256File(helperBinary),
    parsedCanonicalPurposeAuthoritySha256: sha256File(nativeBinary),
    provisioner: inspectImage(provisionerImage),
    runtimeLibraryDigests,
    signer: inspectImage(signerImage),
  };
}

export { harnessImage, provisionerImage, signerImage, ubuntuDigest };
