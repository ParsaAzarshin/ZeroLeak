import { csrfActiveReplayDetector } from '@detectors/active/csrfActiveReplay';
import { headerPathProbesDetector } from '@detectors/active/headerPathProbes';
import { sqliNosqliIndicatorDetector } from '@detectors/active/sqliNosqliIndicator';
import { templateInjectionDetector } from '@detectors/active/templateInjection';
import { validationBypassDetector } from '@detectors/active/validationBypass';
import { xssReflectedDomDetector } from '@detectors/active/xssReflectedDom';
import { xssStoredIndicatorDetector } from '@detectors/active/xssStoredIndicator';
import type { ActiveDetector } from '@detectors/types';

/**
 * All 7 built-in active canary security detectors (run only on user click
 * and strictly on allowlisted localhost ports).
 */
export const ACTIVE_DETECTORS: readonly ActiveDetector[] = [
  xssReflectedDomDetector,
  xssStoredIndicatorDetector,
  sqliNosqliIndicatorDetector,
  templateInjectionDetector,
  headerPathProbesDetector,
  csrfActiveReplayDetector,
  validationBypassDetector,
];

export {
  csrfActiveReplayDetector,
  headerPathProbesDetector,
  sqliNosqliIndicatorDetector,
  templateInjectionDetector,
  validationBypassDetector,
  xssReflectedDomDetector,
  xssStoredIndicatorDetector,
};
