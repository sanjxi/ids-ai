import test from 'node:test';
import assert from 'node:assert/strict';
import { assessUrl, assessScreen } from '../src/services/contentAssessment.js';

test('report actual hostname and distinguish deceptive authority from YouTube', () => {
  assert.equal(assessUrl('https://www.youtube.com/watch?v=a').detail, 'YouTube link');
  const lookalike = assessUrl('https://youtube.com.example.org/');
  assert.equal(lookalike.source, 'youtube.com.example.org');
  assert.equal(lookalike.classification, 'Possible deceptive URL');
  assert.equal(assessUrl('https://youtube.com@example.org/').source, 'example.org');
  assert.equal(assessUrl('http://example.org/').classification, 'Unencrypted HTTP link');
  assert.throws(() => assessUrl('javascript:foo'));
});

test('screen checks require readable text and linked warning indicators', () => {
  assert.equal(assessScreen('', 0).classification, 'Insufficient readable text');
  assert.equal(assessScreen('Your account is locked. Enter your password.', 90).classification, 'Possible credential phishing');
  assert.equal(assessScreen('Your files are encrypted. Pay with bitcoin.', 95).classification, 'Possible ransom demand');
  assert.equal(assessScreen('Welcome to the video library', 94).classification, 'No matching screen indicator');
});

test('invalid hosts are never reported as recognized links', () => {
  for (const value of ['https://.', 'https://.youtube.com', 'https://www..youtube.com', 'https://youtube.com..']) {
    assert.throws(() => assessUrl(value));
  }
  assert.equal(assessUrl('https://youtube.com./').detail, 'YouTube link');
  assert.equal(assessUrl('http://[::1]:3000/').source, '[::1]');
});

test('words containing lock or pay alone do not signal an account warning or payment demand', () => {
  assert.equal(assessScreen('Your account is unlocked. Your password was updated.', 90).classification, 'No matching screen indicator');
  assert.equal(assessScreen('Your files are encrypted. Your plan is set to prepay.', 90).classification, 'No matching screen indicator');
});
