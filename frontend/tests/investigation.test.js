import assert from 'node:assert/strict';
import test from 'node:test';
import { classificationText } from '../src/components/investigation.js';

test('distinguishes a benign model result from a rule check in live history', () => {
  assert.equal(classificationText({ prediction: 'BENIGN', degraded: true }), 'No rule matched');
  assert.equal(classificationText({ prediction: 'BENIGN', detection_method: 'heuristic' }), 'No rule matched');
  assert.equal(classificationText({ prediction: 'BENIGN', detection_method: 'model' }), 'BENIGN');
  assert.equal(classificationText({ prediction: 'SYN burst', degraded: true }), 'SYN burst');
});
