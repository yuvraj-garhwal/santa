/// Copyright 2015 Google Inc. All rights reserved.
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

#import "Source/common/SNTRule.h"

#include <CommonCrypto/CommonCrypto.h>
#include <Kernel/kern/cs_blobs.h>
#include <os/base.h>

#import "Source/common/CoderMacros.h"
#import "Source/common/SNTError.h"
#import "Source/common/SNTSyncConstants.h"

// https://developer.apple.com/help/account/manage-your-team/locate-your-team-id/
static const NSUInteger kExpectedTeamIDLength = 10;

// Upper bound on the length of a Contains/Regex match pattern and of the binary
// identifier it is tested against. The legitimate inputs (TeamID, bundle id,
// process name) are short — a few dozen bytes — so this cap is far above any
// real value. Its purpose is defense-in-depth: it bounds the work an ICU regex
// can do per exec decision, since matchesValue: runs synchronously inside the
// Endpoint Security authorization callback where catastrophic backtracking on a
// long input could stall process launches machine-wide.
static const NSUInteger kMaxFuzzyMatchLength = 1024;

@interface SNTRule ()
@property(readwrite) NSUInteger timestamp;
@property(readwrite) SNTRuleState state;
@property(readwrite) SNTRuleType type;
@property(readwrite) SNTRuleMatchType matchType;
@property(readwrite) NSString* anchorTeamID;
@property(readwrite) NSString* matchPattern;
@property(readwrite) NSString* customMsg;
@property(readwrite) NSString* customURL;
@property(readwrite) NSString* comment;
@property(readwrite) NSString* identifier;
@property(readwrite) NSString* celExpr;
@property(readwrite) NSString* seatbeltPolicy;
@property(readwrite) int64_t ruleId;
// Lazily-compiled regex for SNTRuleMatchTypeRegex rules, cached so the pattern
// is only compiled once per rule object (rule objects are cached in the table).
@property NSRegularExpression* compiledRegex;
@end

@implementation SNTRule

- (instancetype)initWithIdentifier:(NSString*)identifier
                             state:(SNTRuleState)state
                              type:(SNTRuleType)type
                         matchType:(SNTRuleMatchType)matchType
                         customMsg:(NSString*)customMsg
                         customURL:(NSString*)customURL
                         timestamp:(NSUInteger)timestamp
                           comment:(NSString*)comment
                           celExpr:(NSString*)celExpr
                    seatbeltPolicy:(NSString*)seatbeltPolicy
                            ruleId:(int64_t)ruleId
                             error:(NSError**)error {
  self = [super init];
  if (self) {
    if (identifier.length == 0) {
      return nil;
    }

    NSCharacterSet* nonHex =
        [[NSCharacterSet characterSetWithCharactersInString:@"0123456789abcdefABCDEF"] invertedSet];
    NSCharacterSet* nonAlnum = [[NSCharacterSet
        characterSetWithCharactersInString:
            @"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"] invertedSet];

    _matchType = matchType;

    // Contains/Regex rules follow a different validation/normalization path:
    // the identifier is a pattern (with an optional TeamID anchor) rather than
    // an exact key, so the per-type exact-format validation below is skipped.
    if (matchType != SNTRuleMatchTypeExact) {
      if (![self parseFuzzyRuleIdentifier:&identifier
                                     type:type
                                matchType:matchType
                                 nonAlnum:nonAlnum
                                    error:error]) {
        return nil;
      }
    } else
      switch (type) {
      case SNTRuleTypeBinary: OS_FALLTHROUGH;
      case SNTRuleTypeCertificate: {
        if (identifier.length != (CC_SHA256_DIGEST_LENGTH * 2) ||
            [identifier rangeOfCharacterFromSet:nonHex].location != NSNotFound) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }

        // For binary and certificate rules, force the hash identifier to be lowercase hex.
        identifier = [identifier lowercaseString];

        break;
      }

      case SNTRuleTypeTeamID: {
        if (identifier.length != kExpectedTeamIDLength ||
            [identifier rangeOfCharacterFromSet:nonAlnum].location != NSNotFound) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }

        // TeamIDs are always [0-9A-Z], so enforce that the identifier is uppercase
        identifier = [identifier uppercaseString];

        break;
      }

      case SNTRuleTypeSigningID: {
        // SigningID rules are a combination of `TeamID:SigningID`. The TeamID should
        // be forced to be uppercase, but because very loose rules exist for SigningIDs,
        // their case will be kept as-is. However, platform binaries are expected to
        // have the hardcoded string "platform" as the team ID and the case will be left
        // as is.
        NSArray* sidComponents = [identifier componentsSeparatedByString:@":"];
        if (!sidComponents || sidComponents.count < 2) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }

        // The first component is the TeamID
        NSString* teamID = sidComponents[0];

        if (![[teamID lowercaseString] isEqualToString:@"platform"]) {
          if (teamID.length != kExpectedTeamIDLength ||
              [teamID rangeOfCharacterFromSet:nonAlnum].location != NSNotFound) {
            [SNTError populateError:error
                           withCode:SNTErrorCodeRuleInvalidIdentifier
                             format:@"Rule received with invalid identifier for its type %@",
                                    [self invalidIdentifier:identifier forType:type]];
            return nil;
          }
        }

        // The rest of the components are the Signing ID since ":" a legal character.
        // Join all but the last element of the components to rebuild the SigningID.
        NSString* signingID =
            [[sidComponents subarrayWithRange:NSMakeRange(1, sidComponents.count - 1)]
                componentsJoinedByString:@":"];
        if (signingID.length == 0) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }

        // TeamIDs are always [0-9A-Z], so enforce that the TeamID is uppercase, unless "platform"
        if ([[teamID lowercaseString] isEqualToString:@"platform"]) {
          teamID = [teamID lowercaseString];
        } else {
          teamID = [teamID uppercaseString];
        }

        identifier = [NSString stringWithFormat:@"%@:%@", teamID, signingID];
        break;
      }

      case SNTRuleTypeBundleID:
      case SNTRuleTypeProcessName: {
        // BundleID and ProcessName rules share an identical key format:
        //   `<TEAMID>:<value>` (or `platform:<value>` for Apple platform
        //   binaries), where <value> is the CFBundleIdentifier or the process
        //   name respectively.
        //
        // Both the CFBundleIdentifier and the process name are attacker-
        // controlled on their own (anyone can ship a bundle with a chosen
        // identifier, or rename a binary), so we require pairing them with an
        // authenticated TeamID prefix at insert time. The validation is
        // value-agnostic, so the two rule types are handled together here.
        NSArray* components = [identifier componentsSeparatedByString:@":"];
        if (!components || components.count < 2) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }

        NSString* teamID = components[0];
        BOOL isPlatform = [[teamID lowercaseString] isEqualToString:@"platform"];
        if (!isPlatform) {
          if (teamID.length != kExpectedTeamIDLength ||
              [teamID rangeOfCharacterFromSet:nonAlnum].location != NSNotFound) {
            [SNTError populateError:error
                           withCode:SNTErrorCodeRuleInvalidIdentifier
                             format:@"Rule received with invalid identifier for its type %@",
                                    [self invalidIdentifier:identifier forType:type]];
            return nil;
          }
        }

        // The value may legally contain ":" (e.g. a bundle ID), so rejoin all
        // components after the TeamID prefix.
        NSString* value = [[components subarrayWithRange:NSMakeRange(1, components.count - 1)]
            componentsJoinedByString:@":"];
        if (value.length == 0) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }

        teamID = isPlatform ? [teamID lowercaseString] : [teamID uppercaseString];
        identifier = [NSString stringWithFormat:@"%@:%@", teamID, value];
        break;
      }

      case SNTRuleTypeCDHash: {
        if (identifier.length != CS_CDHASH_LEN * 2 ||
            [identifier rangeOfCharacterFromSet:nonHex].location != NSNotFound) {
          [SNTError populateError:error
                         withCode:SNTErrorCodeRuleInvalidIdentifier
                           format:@"Rule received with invalid identifier for its type %@",
                                  [self invalidIdentifier:identifier forType:type]];
          return nil;
        }
        // For CDHash rules, force the hash identifier to be lowercase hex.
        identifier = [identifier lowercaseString];
        break;
      }

      default: {
        break;
      }
    }

    if (state == SNTRuleStateCEL && celExpr.length == 0) {
      [SNTError populateError:error
                     withCode:SNTErrorCodeRuleInvalidCELExpression
                       format:@"Rule received missing CEL expression"];
      return nil;
    }

    if (state == SNTRuleStateSeatbelt && seatbeltPolicy.length == 0) {
      [SNTError populateError:error
                     withCode:SNTErrorCodeRuleInvalid
                       format:@"Rule received with seatbelt state but missing seatbelt policy"];
      return nil;
    }

    _identifier = identifier;
    _state = state;
    _type = type;
    _customMsg = customMsg;
    _customURL = customURL;
    _timestamp = timestamp;
    _comment = comment;
    _celExpr = celExpr;
    _seatbeltPolicy = seatbeltPolicy;
    _ruleId = ruleId;
  }
  return self;
}

// Validates and canonicalizes a Contains/Regex rule identifier. On success
// updates *identifierRef to the canonical stored form and populates
// self.anchorTeamID / self.matchPattern. Returns NO (and populates `error`) if
// the rule type doesn't support fuzzy matching, the pattern is empty, or a
// Regex pattern fails to compile.
- (BOOL)parseFuzzyRuleIdentifier:(NSString**)identifierRef
                            type:(SNTRuleType)type
                       matchType:(SNTRuleMatchType)matchType
                        nonAlnum:(NSCharacterSet*)nonAlnum
                           error:(NSError**)error {
  // Fuzzy matching is only meaningful for the human-readable identifier types.
  // A substring/regex of a hash or signature is nonsensical.
  if (type != SNTRuleTypeTeamID && type != SNTRuleTypeBundleID &&
      type != SNTRuleTypeProcessName) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleInvalidRuleType
                     format:@"Contains/Regex match types are only supported for TeamID, BundleID, "
                            @"and ProcessName rules %@",
                            [self invalidIdentifier:*identifierRef forType:type]];
    return NO;
  }

  NSString* identifier = *identifierRef;
  NSString* anchorTeamID = nil;
  NSString* pattern = identifier;

  // BundleID/ProcessName fuzzy rules may carry an optional `<TEAMID>:` (or
  // `platform:`) anchor. When present, the binary's signer must match the
  // anchor exactly and the pattern is applied to the value portion. TeamID
  // rules match the team id itself, so there is no anchor to parse.
  if (type == SNTRuleTypeBundleID || type == SNTRuleTypeProcessName) {
    NSRange colon = [identifier rangeOfString:@":"];
    if (colon.location != NSNotFound) {
      NSString* prefix = [identifier substringToIndex:colon.location];
      NSString* rest = [identifier substringFromIndex:colon.location + 1];
      BOOL isPlatform = [[prefix lowercaseString] isEqualToString:@"platform"];
      BOOL isTeamID = (prefix.length == kExpectedTeamIDLength &&
                       [prefix rangeOfCharacterFromSet:nonAlnum].location == NSNotFound);
      if (isPlatform || isTeamID) {
        anchorTeamID = isPlatform ? @"platform" : [prefix uppercaseString];
        pattern = rest;
      }
    }
  }

  if (pattern.length == 0) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleInvalidIdentifier
                     format:@"Rule received with empty match pattern %@",
                            [self invalidIdentifier:identifier forType:type]];
    return NO;
  }

  if (pattern.length > kMaxFuzzyMatchLength) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleInvalidIdentifier
                     format:@"Rule received with match pattern exceeding %lu characters %@",
                            (unsigned long)kMaxFuzzyMatchLength,
                            [self invalidIdentifier:identifier forType:type]];
    return NO;
  }

  if (matchType == SNTRuleMatchTypeRegex) {
    NSError* reError;
    NSRegularExpression* re = [NSRegularExpression regularExpressionWithPattern:pattern
                                                                       options:0
                                                                         error:&reError];
    if (!re) {
      [SNTError populateError:error
                     withCode:SNTErrorCodeRuleInvalidIdentifier
                       format:@"Rule received with invalid regular expression '%@': %@", pattern,
                              reError.localizedDescription];
      return NO;
    }
  }

  // Store a canonical form so the same anchor/pattern always serializes
  // identically (the anchor's TeamID is upper-cased above).
  *identifierRef = anchorTeamID ? [NSString stringWithFormat:@"%@:%@", anchorTeamID, pattern]
                                : pattern;
  self.anchorTeamID = anchorTeamID;
  self.matchPattern = pattern;
  return YES;
}

- (instancetype)initWithIdentifier:(NSString*)identifier
                             state:(SNTRuleState)state
                              type:(SNTRuleType)type
                         customMsg:(NSString*)customMsg
                         customURL:(NSString*)customURL
                           celExpr:(NSString*)celExpr
                    seatbeltPolicy:(NSString*)seatbeltPolicy
                            ruleId:(int64_t)ruleId {
  self = [self initWithIdentifier:identifier
                            state:state
                             type:type
                        matchType:SNTRuleMatchTypeExact
                        customMsg:customMsg
                        customURL:customURL
                        timestamp:0
                          comment:nil
                          celExpr:celExpr
                   seatbeltPolicy:seatbeltPolicy
                           ruleId:ruleId
                            error:nil];
  // Initialize timestamp to current time if rule is transitive.
  if (self && state == SNTRuleStateAllowTransitive) {
    [self resetTimestamp];
  }
  return self;
}

- (instancetype)initWithIdentifier:(NSString*)identifier
                             state:(SNTRuleState)state
                              type:(SNTRuleType)type {
  return [self initWithIdentifier:identifier
                            state:state
                             type:type
                        matchType:SNTRuleMatchTypeExact
                        customMsg:nil
                        customURL:nil
                        timestamp:0
                          comment:nil
                          celExpr:nil
                   seatbeltPolicy:nil
                           ruleId:0
                            error:nil];
}

- (NSString*)invalidIdentifier:(NSString*)identifier forType:(SNTRuleType)type {
  static NSDictionary<NSNumber*, NSString*>* const typeStr = @{
    @(SNTRuleTypeCDHash) : kRuleTypeCDHash,
    @(SNTRuleTypeBinary) : kRuleTypeBinary,
    @(SNTRuleTypeSigningID) : kRuleTypeSigningID,
    @(SNTRuleTypeCertificate) : kRuleTypeCertificate,
    @(SNTRuleTypeTeamID) : kRuleTypeTeamID,
    @(SNTRuleTypeBundleID) : kRuleTypeBundleID,
    @(SNTRuleTypeProcessName) : kRuleTypeProcessName,
  };

  return [NSString stringWithFormat:@"(rule type: %@, identifier: %@)",
                                    typeStr[@(type)] ?: @"<unknown>", identifier];
}

// lowercase policy keys and upper case the policy decision.
- (NSDictionary*)normalizeRuleDictionary:(NSDictionary*)dict {
  NSMutableDictionary* newDict = [NSMutableDictionary dictionaryWithCapacity:dict.count];
  for (id rawKey in dict) {
    if (![rawKey isKindOfClass:[NSString class]]) continue;
    NSString* key = (NSString*)rawKey;
    NSString* newKey = [key lowercaseString];
    if (([newKey isEqualToString:kRulePolicy] || [newKey isEqualToString:kRuleType]) &&
        [dict[key] isKindOfClass:[NSString class]]) {
      newDict[newKey] = [dict[key] uppercaseString];
    } else {
      newDict[newKey] = dict[key];
    }
  }
  return newDict;
}

// Converts rule information from santactl or static rules into a SNTRule.
- (instancetype)initWithDictionary:(NSDictionary*)rawDict error:(NSError**)error {
  if (![rawDict isKindOfClass:[NSDictionary class]]) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeInvalidType
                     format:@"Rule received with invalid type %@", [rawDict class]];
    return nil;
  }

  NSDictionary* dict = [self normalizeRuleDictionary:rawDict];

  NSString* identifier = dict[kRuleIdentifier];
  if (![identifier isKindOfClass:[NSString class]] || !identifier.length) {
    identifier = dict[kRuleSHA256];
  }
  if (![identifier isKindOfClass:[NSString class]] || !identifier.length) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleMissingIdentifier
                     format:@"Rule received with missing/invalid identifier '%@'", identifier];
    return nil;
  }

  NSString* policyString = dict[kRulePolicy];
  SNTRuleState state;
  if (![policyString isKindOfClass:[NSString class]]) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleMissingPolicy
                     format:@"Rule received with missing/invalid policy '%@'", policyString];
    return nil;
  }
  if ([policyString isEqual:kRulePolicyAllowlist] ||
      [policyString isEqual:kRulePolicyAllowlistDeprecated]) {
    state = SNTRuleStateAllow;
  } else if ([policyString isEqual:kRulePolicyAllowlistCompiler] ||
             [policyString isEqual:kRulePolicyAllowlistCompilerDeprecated]) {
    state = SNTRuleStateAllowCompiler;
  } else if ([policyString isEqual:kRulePolicyAllowlistLocalBinary]) {
    state = SNTRuleStateAllowLocalBinary;
  } else if ([policyString isEqual:kRulePolicyAllowlistLocalSigningID]) {
    state = SNTRuleStateAllowLocalSigningID;
  } else if ([policyString isEqual:kRulePolicyBlocklist] ||
             [policyString isEqual:kRulePolicyBlocklistDeprecated]) {
    state = SNTRuleStateBlock;
  } else if ([policyString isEqual:kRulePolicySilentBlocklist] ||
             [policyString isEqual:kRulePolicySilentBlocklistDeprecated]) {
    state = SNTRuleStateSilentBlock;
  } else if ([policyString isEqual:kRulePolicyRemove]) {
    state = SNTRuleStateRemove;
  } else if ([policyString isEqual:kRulePolicyCEL]) {
    state = SNTRuleStateCEL;
  } else {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleInvalidPolicy
                     format:@"Rule received with invalid policy '%@'", policyString];
    return nil;
  }

  NSString* ruleTypeString = dict[kRuleType];
  SNTRuleType type;
  if (![ruleTypeString isKindOfClass:[NSString class]]) {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleMissingRuleType
                     format:@"Rule received with missing/invalid rule type '%@'", ruleTypeString];
    return nil;
  }
  if ([ruleTypeString isEqual:kRuleTypeBinary]) {
    type = SNTRuleTypeBinary;
  } else if ([ruleTypeString isEqual:kRuleTypeCertificate]) {
    type = SNTRuleTypeCertificate;
  } else if ([ruleTypeString isEqual:kRuleTypeTeamID]) {
    type = SNTRuleTypeTeamID;
  } else if ([ruleTypeString isEqual:kRuleTypeSigningID]) {
    type = SNTRuleTypeSigningID;
  } else if ([ruleTypeString isEqual:kRuleTypeCDHash]) {
    type = SNTRuleTypeCDHash;
  } else if ([ruleTypeString isEqual:kRuleTypeBundleID]) {
    type = SNTRuleTypeBundleID;
  } else if ([ruleTypeString isEqual:kRuleTypeProcessName]) {
    type = SNTRuleTypeProcessName;
  } else {
    [SNTError populateError:error
                   withCode:SNTErrorCodeRuleInvalidRuleType
                     format:@"Rule received with invalid rule type '%@'", ruleTypeString];
    return nil;
  }

  NSString* customMsg = dict[kRuleCustomMsg];
  if (![customMsg isKindOfClass:[NSString class]] || customMsg.length == 0) {
    customMsg = nil;
  }

  NSString* customURL = dict[kRuleCustomURL];
  if (![customURL isKindOfClass:[NSString class]] || customURL.length == 0) {
    customURL = nil;
  }

  NSString* comment = dict[kRuleComment];
  if (![comment isKindOfClass:[NSString class]] || comment.length == 0) {
    comment = nil;
  }

  NSString* celExpr = dict[kRuleCELExpr];
  if (![celExpr isKindOfClass:[NSString class]] || celExpr.length == 0) {
    celExpr = nil;
  }

  // match_type is optional and defaults to EXACT, so rules authored before this
  // field existed continue to parse unchanged.
  SNTRuleMatchType matchType = SNTRuleMatchTypeExact;
  NSString* matchTypeString = dict[kRuleMatchType];
  if ([matchTypeString isKindOfClass:[NSString class]] && matchTypeString.length) {
    NSString* upper = [matchTypeString uppercaseString];
    if ([upper isEqual:kRuleMatchTypeExact]) {
      matchType = SNTRuleMatchTypeExact;
    } else if ([upper isEqual:kRuleMatchTypeContains]) {
      matchType = SNTRuleMatchTypeContains;
    } else if ([upper isEqual:kRuleMatchTypeRegex]) {
      matchType = SNTRuleMatchTypeRegex;
    } else {
      [SNTError populateError:error
                     withCode:SNTErrorCodeRuleInvalidRuleType
                       format:@"Rule received with invalid match type '%@'", matchTypeString];
      return nil;
    }
  }

  return [self initWithIdentifier:identifier
                            state:state
                             type:type
                        matchType:matchType
                        customMsg:customMsg
                        customURL:customURL
                        timestamp:0
                          comment:comment
                          celExpr:celExpr
                   seatbeltPolicy:nil
                           ruleId:0
                            error:error];
}

- (instancetype)initStaticRuleWithDictionary:(NSDictionary*)rawDict error:(NSError**)error {
  self = [self initWithDictionary:rawDict error:error];
  if (self) {
    _staticRule = YES;
  }
  return self;
}

#pragma mark NSSecureCoding

+ (BOOL)supportsSecureCoding {
  return YES;
}

- (void)encodeWithCoder:(NSCoder*)coder {
  ENCODE(coder, identifier);
  ENCODE_BOXABLE(coder, state);
  ENCODE_BOXABLE(coder, type);
  ENCODE_BOXABLE(coder, matchType);
  ENCODE(coder, anchorTeamID);
  ENCODE(coder, matchPattern);
  ENCODE(coder, customMsg);
  ENCODE(coder, customURL);
  ENCODE_BOXABLE(coder, timestamp);
  ENCODE(coder, comment);
  ENCODE(coder, celExpr);
  ENCODE(coder, seatbeltPolicy);
  ENCODE_BOXABLE(coder, staticRule);
  ENCODE_BOXABLE(coder, ruleId);
}

- (instancetype)initWithCoder:(NSCoder*)decoder {
  self = [super init];
  if (self) {
    DECODE(decoder, identifier, NSString);
    DECODE_SELECTOR(decoder, state, NSNumber, intValue);
    DECODE_SELECTOR(decoder, type, NSNumber, intValue);
    DECODE_SELECTOR(decoder, matchType, NSNumber, integerValue);
    DECODE(decoder, anchorTeamID, NSString);
    DECODE(decoder, matchPattern, NSString);
    DECODE(decoder, customMsg, NSString);
    DECODE(decoder, customURL, NSString);
    DECODE_SELECTOR(decoder, timestamp, NSNumber, unsignedIntegerValue);
    DECODE(decoder, comment, NSString);
    DECODE(decoder, celExpr, NSString);
    DECODE(decoder, seatbeltPolicy, NSString);
    DECODE_SELECTOR(decoder, staticRule, NSNumber, boolValue);
    DECODE_SELECTOR(decoder, ruleId, NSNumber, longLongValue);
  }
  return self;
}

- (NSString*)ruleStateToPolicyString:(SNTRuleState)state {
  switch (state) {
    case SNTRuleStateAllow: return kRulePolicyAllowlist;
    case SNTRuleStateAllowCompiler: return kRulePolicyAllowlistCompiler;
    case SNTRuleStateBlock: return kRulePolicyBlocklist;
    case SNTRuleStateSilentBlock: return kRulePolicySilentBlocklist;
    case SNTRuleStateRemove: return kRulePolicyRemove;
    case SNTRuleStateAllowTransitive: return @"AllowTransitive";
    case SNTRuleStateAllowLocalBinary: return kRulePolicyAllowlistLocalBinary;
    case SNTRuleStateAllowLocalSigningID: return kRulePolicyAllowlistLocalSigningID;
    case SNTRuleStateCEL: return kRulePolicyCEL;
    case SNTRuleStateSeatbelt: return @"Seatbelt";
    // This should never be hit. But is here for completion.
    default: return @"Unknown";
  }
}

- (NSString*)ruleTypeToString:(SNTRuleType)ruleType {
  switch (ruleType) {
    case SNTRuleTypeBinary: return kRuleTypeBinary;
    case SNTRuleTypeCertificate: return kRuleTypeCertificate;
    case SNTRuleTypeTeamID: return kRuleTypeTeamID;
    case SNTRuleTypeSigningID: return kRuleTypeSigningID;
    case SNTRuleTypeCDHash: return kRuleTypeCDHash;
    case SNTRuleTypeBundleID: return kRuleTypeBundleID;
    case SNTRuleTypeProcessName: return kRuleTypeProcessName;
    // This should never be hit. If we have rule types of Unknown then there's a
    // coding error somewhere.
    default: return @"Unknown";
  }
}

- (NSString*)matchTypeToString:(SNTRuleMatchType)matchType {
  switch (matchType) {
    case SNTRuleMatchTypeExact: return kRuleMatchTypeExact;
    case SNTRuleMatchTypeContains: return kRuleMatchTypeContains;
    case SNTRuleMatchTypeRegex: return kRuleMatchTypeRegex;
    default: return kRuleMatchTypeExact;
  }
}

// Returns an NSDictionary representation of the rule. Primarily use for
// exporting rules.
- (NSDictionary*)dictionaryRepresentation {
  NSMutableDictionary* dict = [@{
    kRuleIdentifier : self.identifier,
    kRulePolicy : [self ruleStateToPolicyString:self.state],
    kRuleType : [self ruleTypeToString:self.type],
    kRuleCustomMsg : self.customMsg ?: @"",
    kRuleCustomURL : self.customURL ?: @"",
    kRuleComment : self.comment ?: @"",
    kRuleCELExpr : self.celExpr ?: @"",
  } mutableCopy];
  // Only emit match_type for fuzzy rules so exact-rule exports remain unchanged.
  if (self.matchType != SNTRuleMatchTypeExact) {
    dict[kRuleMatchType] = [self matchTypeToString:self.matchType];
  }
  return dict;
}

- (BOOL)isEqual:(id)other {
  if (other == self) return YES;
  if (![other isKindOfClass:[SNTRule class]]) return NO;
  SNTRule* o = other;
  return (
      [self.identifier isEqual:o.identifier] && self.state == o.state && self.type == o.type &&
      self.matchType == o.matchType &&
      (self.celExpr == o.celExpr || [self.celExpr isEqual:o.celExpr]) &&
      (self.seatbeltPolicy == o.seatbeltPolicy || [self.seatbeltPolicy isEqual:o.seatbeltPolicy]));
}

- (NSUInteger)hash {
  NSUInteger prime = 31;
  NSUInteger result = 1;
  result = prime * result + [self.identifier hash];
  result = prime * result + self.state;
  result = prime * result + self.type;
  result = prime * result + self.matchType;
  result = prime * result + [self.celExpr hash];
  result = prime * result + [self.seatbeltPolicy hash];
  return result;
}

- (NSString*)description {
  return [NSString
      stringWithFormat:@"SNTRule: Identifier: %@, State: %ld, Type: %ld, Timestamp: %lu",
                       self.identifier, self.state, self.type, (unsigned long)self.timestamp];
}

- (NSString*)stringifyWithColor:(BOOL)colorize {
  NSMutableString* output;
  // Rule state is saved as eventState for output colorization down below
  SNTEventState eventState = SNTEventStateUnknown;

  switch (self.state) {
    case SNTRuleStateUnknown: return @"None"; break;
    case SNTRuleStateAllow: OS_FALLTHROUGH;
    case SNTRuleStateAllowCompiler: OS_FALLTHROUGH;
    case SNTRuleStateAllowTransitive:
      output = [@"Allowed" mutableCopy];
      eventState = SNTEventStateAllow;
      break;
    case SNTRuleStateBlock: OS_FALLTHROUGH;
    case SNTRuleStateSilentBlock:
      output = [@"Blocked" mutableCopy];
      eventState = SNTEventStateBlock;
      break;
    case SNTRuleStateCEL: OS_FALLTHROUGH;
    case SNTRuleStateCELv2: output = [@"CEL" mutableCopy]; break;
    case SNTRuleStateSeatbelt: output = [@"Seatbelt" mutableCopy]; break;
    case SNTRuleStateRemove: OS_FALLTHROUGH;
    default:
      output = [NSMutableString stringWithFormat:@"Unexpected rule state: %ld", self.state];
      break;
  }

  [output appendString:@" ("];

  switch (self.type) {
    case SNTRuleTypeUnknown: [output appendString:@"Unknown"]; break;
    case SNTRuleTypeCDHash: [output appendString:@"CDHash"]; break;
    case SNTRuleTypeBinary: [output appendString:@"Binary"]; break;
    case SNTRuleTypeSigningID: [output appendString:@"SigningID"]; break;
    case SNTRuleTypeCertificate: [output appendString:@"Certificate"]; break;
    case SNTRuleTypeTeamID: [output appendString:@"TeamID"]; break;
    case SNTRuleTypeBundleID: [output appendString:@"BundleID"]; break;
    case SNTRuleTypeProcessName: [output appendString:@"ProcessName"]; break;
    default:
      output = [NSMutableString stringWithFormat:@"Unexpected rule type: %ld", self.type];
      break;
  }

  // Surface the match type for fuzzy rules (Exact is the implicit default).
  if (self.matchType != SNTRuleMatchTypeExact) {
    [output appendFormat:@", %@", [self matchTypeToString:self.matchType]];
  }

  // Add additional attributes
  switch (self.state) {
    case SNTRuleStateAllowCompiler: [output appendString:@", Compiler"]; break;
    case SNTRuleStateAllowTransitive: [output appendString:@", Transitive"]; break;
    case SNTRuleStateSilentBlock: [output appendString:@", Silent"]; break;
    default: break;
  }

  if (self.staticRule) {
    [output appendString:@", Static"];
  }

  [output appendString:@")"];

  // Colorize
  if (colorize) {
    if ((SNTEventStateAllow & eventState)) {
      [output insertString:@"\033[32m" atIndex:0];
      [output appendString:@"\033[0m"];
    } else if ((SNTEventStateBlock & eventState)) {
      [output insertString:@"\033[31m" atIndex:0];
      [output appendString:@"\033[0m"];
    } else {
      [output insertString:@"\033[33m" atIndex:0];
      [output appendString:@"\033[0m"];
    }
  }

  if (self.state == SNTRuleStateAllowTransitive) {
    NSDate* date = [NSDate dateWithTimeIntervalSinceReferenceDate:self.timestamp];
    [output appendString:[NSString stringWithFormat:@"\nlast access date: %@", [date description]]];
  }
  return output;
}

#pragma mark Fuzzy Matching

- (BOOL)matchesValue:(NSString*)value
              teamID:(NSString*)teamID
      platformBinary:(BOOL)platformBinary {
  // Exact rules never match through this path; they go through the rule table's
  // hashed equality lookup.
  if (self.matchType == SNTRuleMatchTypeExact) return NO;
  if (value.length == 0 || self.matchPattern.length == 0) return NO;

  // Bound the input length before running a (potentially backtracking) regex on
  // the synchronous exec-decision path. Legitimate identifiers are short; an
  // over-long value is not a real bundle id / process name / team id, so it is
  // safe to treat as a non-match rather than risk stalling the ES callback.
  if (value.length > kMaxFuzzyMatchLength) return NO;

  // Anchored rules require the binary's signer to match exactly before the
  // pattern is even considered. This is what keeps an anchored fuzzy rule
  // scoped to a single, authenticated developer.
  if (self.anchorTeamID) {
    NSString* signer = platformBinary ? @"platform" : [teamID uppercaseString];
    if (![signer isEqualToString:self.anchorTeamID]) return NO;
  }

  switch (self.matchType) {
    case SNTRuleMatchTypeContains:
      return [value rangeOfString:self.matchPattern].location != NSNotFound;
    case SNTRuleMatchTypeRegex: {
      if (!self.compiledRegex) {
        self.compiledRegex = [NSRegularExpression regularExpressionWithPattern:self.matchPattern
                                                                       options:0
                                                                         error:nil];
      }
      // A pattern that failed to compile should have been rejected at insert
      // time; treat a nil regex here as a non-match rather than crashing.
      if (!self.compiledRegex) return NO;
      return [self.compiledRegex numberOfMatchesInString:value
                                                 options:0
                                                   range:NSMakeRange(0, value.length)] > 0;
    }
    default: return NO;
  }
}

#pragma mark Last-access Timestamp

- (void)resetTimestamp {
  self.timestamp = (NSUInteger)[[NSDate date] timeIntervalSinceReferenceDate];
}

@end
