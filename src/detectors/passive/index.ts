import type { Detector } from '@detectors/types';
import { clickjackingDetector } from './clickjacking';
import { clientValidationDetector } from './clientValidation';
import { cookieFlagsDetector } from './cookieFlags';
import { csrfPassiveDetector } from './csrfPassive';
import { dangerousDomDetector } from './dangerousDom';
import { fileUploadHardeningDetector } from './fileUploadHardening';
import { hiddenFieldTamperingDetector } from './hiddenFieldTampering';
import { insecureTransportDetector } from './insecureTransport';
import { openRedirectHintsDetector } from './openRedirectHints';
import { securityHeadersDetector } from './securityHeaders';
import { sensitiveFieldsDetector } from './sensitiveFields';
import { sriCheckDetector } from './sriCheck';

/**
 * All 12 built-in passive security detectors.
 */
export const PASSIVE_DETECTORS: readonly Detector[] = [
  csrfPassiveDetector,
  insecureTransportDetector,
  sensitiveFieldsDetector,
  clientValidationDetector,
  clickjackingDetector,
  securityHeadersDetector,
  dangerousDomDetector,
  sriCheckDetector,
  hiddenFieldTamperingDetector,
  openRedirectHintsDetector,
  cookieFlagsDetector,
  fileUploadHardeningDetector,
];

export {
  clickjackingDetector,
  clientValidationDetector,
  cookieFlagsDetector,
  csrfPassiveDetector,
  dangerousDomDetector,
  fileUploadHardeningDetector,
  hiddenFieldTamperingDetector,
  insecureTransportDetector,
  openRedirectHintsDetector,
  securityHeadersDetector,
  sensitiveFieldsDetector,
  sriCheckDetector,
};
