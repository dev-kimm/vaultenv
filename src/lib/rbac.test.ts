import test from 'node:test';
import assert from 'node:assert/strict';
import {
  canManageCliTokens,
  canManageMembers,
  canReadEnvironment,
  canWriteEnvironment,
  defaultEnvScopesForRole,
} from './rbac';

test('owner has read, write, member management, and CLI token permissions everywhere', () => {
  assert.equal(canReadEnvironment('owner', [], 'production'), true);
  assert.equal(canWriteEnvironment('owner', [], 'production'), true);
  assert.equal(canManageMembers('owner'), true);
  assert.equal(canManageCliTokens('owner', [], 'production'), true);
});

test('developer can only read/write within assigned environment scopes and cannot manage members', () => {
  const scopes = defaultEnvScopesForRole('developer');
  assert.deepEqual(scopes, ['development', 'staging']);

  assert.equal(canReadEnvironment('developer', scopes, 'development'), true);
  assert.equal(canWriteEnvironment('developer', scopes, 'staging'), true);
  assert.equal(canReadEnvironment('developer', scopes, 'production'), false);
  assert.equal(canWriteEnvironment('developer', scopes, 'production'), false);
  assert.equal(canManageMembers('developer'), false);
  assert.equal(canManageCliTokens('developer', scopes, 'staging'), true);
  assert.equal(canManageCliTokens('developer', scopes, 'production'), false);
});

test('viewer has read-only access within scopes and cannot write or issue CLI tokens', () => {
  assert.equal(canReadEnvironment('viewer', ['development'], 'development'), true);
  assert.equal(canReadEnvironment('viewer', ['development'], 'production'), false);
  assert.equal(canWriteEnvironment('viewer', ['development'], 'development'), false);
  assert.equal(canManageCliTokens('viewer', ['development'], 'development'), false);
  assert.equal(canManageMembers('viewer'), false);
});
