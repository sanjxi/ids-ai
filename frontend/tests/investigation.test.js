import assert from 'node:assert/strict';
import test from 'node:test';
import { alertAction, classificationText, confidenceText, detectorName } from '../src/components/investigation.js';

test('a grouped PCAP detection is distinct from a new alert', () => {
  assert.equal(alertAction({ alert_generated: true, alert_created: true }), 'Created');
  assert.equal(alertAction({ alert_generated: true, alert_created: false }), 'Grouped');
  assert.equal(alertAction({ alert_generated: false, alert_created: false }), 'None');
});

test('distinguishes a benign model result from a rule check in live history', () => {
  assert.equal(classificationText({ prediction: 'BENIGN', degraded: true }), 'No rule matched');
  assert.equal(classificationText({ prediction: 'BENIGN', detection_method: 'heuristic' }), 'No rule matched');
  assert.equal(classificationText({ prediction: 'BENIGN', detection_method: 'model' }), 'BENIGN');
  assert.equal(classificationText({ prediction: 'SYN burst', degraded: true }), 'SYN burst');
});

test('flow details only show confidence for a measured model prediction', () => {
  const live = {source: 'live', detection_method: 'model', model_used: 'XGBoost', confidence: .9541};
  assert.equal(detectorName(live), 'XGBoost');
  assert.equal(confidenceText(live), '95.4%');
  assert.equal(confidenceText({...live, confidence: 0}), '0.0%');
  assert.equal(confidenceText({...live, confidence: null}), 'Unavailable');
  assert.equal(confidenceText({...live, detection_method: 'heuristic'}), 'Not scored');
  assert.equal(confidenceText({...live, source: 'demo'}), 'Simulated');
  assert.equal(detectorName({}), 'Unrecorded');
  assert.equal(confidenceText({}), 'Unavailable');
});
