import test from 'node:test';
import assert from 'node:assert/strict';
import {
  ARCHITECTURE_NODES,
  SCENARIO_TRACES,
  getNodeScenarioVerdict,
  getNodesForLens,
} from './architectureFlow.ts';

test('getNodesForLens returns full architecture and focuses PEP or SecOps nodes cleanly', () => {
  const full = getNodesForLens('full');
  assert.equal(full.length, ARCHITECTURE_NODES.length);

  const pep = getNodesForLens('pep');
  assert.ok(pep.some((n) => n.id === 'pep_gateway'));
  assert.ok(pep.some((n) => n.id === 'policy_engine'));
  assert.ok(pep.some((n) => n.id === 'policy_admin'));
  assert.ok(pep.some((n) => n.id === 'ztna_proxy_sdp'));

  const secops = getNodesForLens('secops');
  assert.ok(secops.some((n) => n.id === 'perimeter_fw_dns'));
  assert.ok(secops.some((n) => n.id === 'dlp_threat_engine'));
  assert.ok(secops.some((n) => n.id === 'audit_siem'));
});

test('SCENARIO_TRACES model allow, step_up challenge, and deny revocation paths accurately', () => {
  assert.equal(SCENARIO_TRACES.allow.finalVerdict, 'ALLOW');
  assert.equal(SCENARIO_TRACES.step_up.finalVerdict, 'CHALLENGE');
  assert.equal(SCENARIO_TRACES.deny.finalVerdict, 'DENY');

  const pepStepUp = getNodeScenarioVerdict('policy_engine', 'step_up');
  assert.equal(pepStepUp.verdict, 'CHALLENGE');
  assert.ok(pepStepUp.step?.detail.includes('require_mfa'));

  const proxyStepUp = getNodeScenarioVerdict('ztna_proxy_sdp', 'step_up');
  assert.equal(proxyStepUp.verdict, 'BLOCK');

  const adminDeny = getNodeScenarioVerdict('policy_admin', 'deny');
  assert.equal(adminDeny.verdict, 'BLOCK');
  assert.ok(adminDeny.step?.detail.includes('revokes'));

  const fwIdleOnStepUp = getNodeScenarioVerdict('perimeter_fw_dns', 'step_up');
  assert.equal(fwIdleOnStepUp.verdict, 'IDLE');
});
