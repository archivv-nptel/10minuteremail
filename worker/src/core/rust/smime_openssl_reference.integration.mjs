// Offline S/MIME acceptance reference. This does not power the Worker.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test } from 'node:test';
import { MimeSmimeParserRepository } from './rust_wasm_mime_smime_parser_adapter.ts';

test('OpenSSL reference accepts trusted detached and opaque mail and rejects untrusted mail', async () => {
  const cwd = mkdtempSync(join(tmpdir(), 'r25-smime-fixture-'));
  const sender = 'alice@example.test';
  const run = (args, expected = true) => {
    const result = spawnSync('openssl', args, { cwd, encoding: 'utf8', timeout: 15_000 });
    assert.ifError(result.error);
    assert.equal(result.signal, null);
    if (expected) assert.equal(result.status, 0, result.stderr);
    else assert.notEqual(result.status, 0, 'OpenSSL unexpectedly accepted the fixture');
  };
  try {
    assert.equal(spawnSync('openssl', ['version'], { cwd, timeout: 15_000 }).status, 0);
    const createRoot = name => run([
      'req', '-new', '-x509', '-newkey', 'rsa:2048', '-noenc', '-days', '2',
      '-subj', '/CN=' + name, '-keyout', name + '.key', '-out', name + '.pem',
      '-addext', 'basicConstraints=critical,CA:TRUE',
      '-addext', 'keyUsage=critical,keyCertSign,cRLSign',
    ]);
    createRoot('trusted-test-root');
    createRoot('other-test-root');
    run(['req', '-new', '-newkey', 'rsa:2048', '-noenc', '-subj', '/CN=Alice Fixture',
      '-keyout', 'leaf.key', '-out', 'leaf.csr']);
    writeFileSync(join(cwd, 'extensions.cnf'), [
      'basicConstraints=critical,CA:FALSE', 'keyUsage=critical,digitalSignature',
      'extendedKeyUsage=emailProtection', 'subjectAltName=email:' + sender,
    ].join('\n'));
    run(['x509', '-req', '-in', 'leaf.csr', '-CA', 'trusted-test-root.pem',
      '-CAkey', 'trusted-test-root.key', '-CAcreateserial', '-days', '1',
      '-extfile', 'extensions.cnf', '-out', 'leaf.pem']);
    const fixture = 'Content-Type: text/plain\r\n\r\nFixture before verification.\r\n';
    writeFileSync(join(cwd, 'body.mime'), fixture);
    const verify = (input, ca, email, expected) => run([
      'cms', '-verify', '-inform', 'SMIME', '-in', input, '-out', 'output.mime',
      '-CAfile', ca, '-no-CApath', '-no-CAstore', '-purpose', 'smimesign',
      '-verify_email', email, '-auth_level', '2',
    ], expected);

    const parser = new MimeSmimeParserRepository();
    for (const [name, mode] of [['detached', []], ['opaque', ['-nodetach']]]) {
      const file = name + '.eml';
      run(['cms', '-sign', '-in', 'body.mime', '-outform', 'SMIME', '-out', file,
        '-signer', 'leaf.pem', '-inkey', 'leaf.key', '-md', 'sha256', ...mode]);
      verify(file, 'trusted-test-root.pem', sender, true);
      assert.equal(readFileSync(join(cwd, 'output.mime'), 'utf8'), fixture);
      verify(file, 'other-test-root.pem', sender, false);
      verify(file, 'trusted-test-root.pem', 'other@example.test', false);
      const rawMime = readFileSync(join(cwd, file), 'utf8');
      const { job } = await parser.parseAndStore('fixture-tenant', { rawMime, idempotencyKey: name });
      assert.equal(job.smime.signed, true, name);
      assert.equal(job.smime.verified, false);
      assert.equal(job.smime.signerHint, null);
    }

    const encryptedType = readFileSync(join(cwd, 'opaque.eml'), 'utf8')
      .replace(/smime-type=signed-data/i, 'smime-type=enveloped-data');
    assert.match(encryptedType, /smime-type=enveloped-data/i);
    const { job: encrypted } = await parser.parseAndStore('fixture-tenant', {
      rawMime: encryptedType, idempotencyKey: 'encrypted-label',
    });
    assert.equal(encrypted.smime.signed, false);
    assert.equal(encrypted.smime.verified, false);

    const original = readFileSync(join(cwd, 'detached.eml'), 'utf8');
    const modified = original.replace('Fixture before verification.', 'Fixture content changed.');
    assert.notEqual(modified, original);
    writeFileSync(join(cwd, 'modified.eml'), modified);
    verify('modified.eml', 'trusted-test-root.pem', sender, false);
  } finally {
    rmSync(cwd, { recursive: true, force: true });
  }
});
