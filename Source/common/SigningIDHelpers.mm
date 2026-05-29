/// Copyright 2024 Google LLC
/// Copyright 2025 North Pole Security, Inc.
///
/// Licensed under the Apache License, Version 2.0 (the "License");
/// you may not use this file except in compliance with the License.
/// You may obtain a copy of the License at
///
///     http://www.apache.org/licenses/LICENSE-2.0
///
/// Unless required by applicable law or agreed to in writing, software
/// distributed under the License is distributed on an "AS IS" BASIS,
/// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
/// See the License for the specific language governing permissions and
/// limitations under the License.

#import "Source/common/SigningIDHelpers.h"
#import "Source/common/MOLCodesignChecker.h"
#import "Source/common/SNTLogging.h"

NSString* FormatSigningID(NSString* signingID, NSString* teamID, BOOL isPlatformBinary) {
  if (!signingID.length) {
    return nil;
  }

  if (!teamID.length) {
    if (isPlatformBinary) {
      return [NSString stringWithFormat:@"%@:%@", @"platform", signingID];
    } else {
      return nil;
    }
  }

  return [NSString stringWithFormat:@"%@:%@", teamID, signingID];
}

NSString* FormatSigningID(MOLCodesignChecker* csc) {
  return FormatSigningID(csc.signingID, csc.teamID, csc.platformBinary);
}

// Build a `<TeamID>:<value>` (or `platform:<value>`) composite rule key.
// Returns nil when there is no value, or when the binary lacks both a TeamID
// and the platform-binary marker — bare values are intentionally not looked up
// because they are attacker-controlled. Shared by BundleID and ProcessName,
// which use the same key format.
static NSString* FormatCompositeRuleKey(NSString* value, NSString* teamID, BOOL isPlatformBinary) {
  if (!value.length) return nil;
  if (isPlatformBinary) return [NSString stringWithFormat:@"platform:%@", value];
  if (!teamID.length) return nil;
  return [NSString stringWithFormat:@"%@:%@", teamID, value];
}

NSString* FormatBundleID(NSString* bundleID, NSString* teamID, BOOL isPlatformBinary) {
  return FormatCompositeRuleKey(bundleID, teamID, isPlatformBinary);
}

NSString* FormatProcessName(NSString* processName, NSString* teamID, BOOL isPlatformBinary) {
  return FormatCompositeRuleKey(processName, teamID, isPlatformBinary);
}
