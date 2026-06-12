/// Copyright 2015-2022 Google Inc. All rights reserved.
/// Copyright 2024 North Pole Security, Inc.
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

#import <Foundation/Foundation.h>

#import "Source/common/SNTCommonEnums.h"

///
///  Represents a Rule.
///
@interface SNTRule : NSObject <NSSecureCoding>

///
///  The hash of the object this rule is for
///
@property(readonly, copy) NSString* identifier;

///
///  The state of this rule
///
@property(readonly) SNTRuleState state;

///
///  The type of object this rule is for (binary, certificate)
///
@property(readonly) SNTRuleType type;

///
///  How this rule's identifier is matched against a binary's identifier.
///  Defaults to SNTRuleMatchTypeExact. Only TeamID, BundleID, and ProcessName
///  rules may use Contains/Regex.
///
@property(readonly) SNTRuleMatchType matchType;

///
///  For Contains/Regex rules on BundleID/ProcessName: the optional exact TeamID
///  (or the literal "platform") this rule is anchored to. When non-nil, a binary
///  only matches if its signer matches this anchor. nil for un-anchored fuzzy
///  rules (which match any binary) and for all Exact rules.
///
@property(readonly) NSString* anchorTeamID;

///
///  For Contains/Regex rules: the pattern compared against the binary's
///  identifier (a substring for Contains, an ICU regular expression for Regex).
///  nil for Exact rules.
///
@property(readonly) NSString* matchPattern;

///
///  A custom message that will be displayed if this rule blocks a binary from executing
///
@property(readonly, copy) NSString* customMsg;

///
///  A custom URL to take the user to when this binary is blocked from executing.
///
@property(readonly, copy) NSString* customURL;

///
///  The time when this rule was last retrieved from the rules database, if rule is transitive.
///  Stored as number of seconds since 00:00:00 UTC on 1 January 2001.
///
@property(readonly) NSUInteger timestamp;

///
///  A comment attached to this rule. This is intended only for local rules.
///
@property(readonly, copy) NSString* comment;

///
///  A CEL expression for this rule, required if the state is SNTRuleStateCEL.
///
@property(readonly, copy) NSString* celExpr;

///
///  A seatbelt (SBPL) sandbox policy for this rule.
///
@property(readonly, copy) NSString* seatbeltPolicy;

///
///  Whether this rule is a static rule.
///
@property(readonly) BOOL staticRule;

///
///  The server-assigned rule ID, used to correlate events back to rules.
///
@property(readonly) int64_t ruleId;

///
///  Designated initializer.
///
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
                             error:(NSError**)error;

///
///  Initialize with a default timestamp: current time if rule state is transitive, 0 otherwise.
///
- (instancetype)initWithIdentifier:(NSString*)identifier
                             state:(SNTRuleState)state
                              type:(SNTRuleType)type
                         customMsg:(NSString*)customMsg
                         customURL:(NSString*)customURL
                           celExpr:(NSString*)celExpr
                    seatbeltPolicy:(NSString*)seatbeltPolicy
                            ruleId:(int64_t)ruleId;

///
///  Initialize with a default timestamp: current time if rule state is transitive, 0 otherwise.
///
- (instancetype)initWithIdentifier:(NSString*)identifier
                             state:(SNTRuleState)state
                              type:(SNTRuleType)type;

///
///  Initialize with a dictionary received from santactl or a static rule.
///
///  As these methods could potentially pass in a "manually-crafted" dictionary this method
///  will normalize casing of the passed dictionary before trying to parse it. This is
///  potentially a little slow, so this method should not be used in any hot paths.
///
///  If the passed dict cannot be parsed as a rule nil will be returned. Additionally, if the error
///  parameter is a non-nil pointer then it will be populated with an appropriate error object.
///
- (instancetype)initWithDictionary:(NSDictionary*)rawDict error:(NSError**)error;
- (instancetype)initStaticRuleWithDictionary:(NSDictionary*)rawDict error:(NSError**)error;

///
///  Stringify the rule with optional colorization.
///
- (NSString*)stringifyWithColor:(BOOL)colorize;

///
///  Sets timestamp of rule to the current time.
///
- (void)resetTimestamp;

///
///  Returns a dictionary representation of the rule.
///
- (NSDictionary*)dictionaryRepresentation;

///
///  Evaluates a Contains/Regex rule against a binary's identifier.
///
///  @param value The binary's bare identifier of this rule's type — the
///      CFBundleIdentifier, process name, or TeamID.
///  @param teamID The binary's authenticated TeamID (may be nil), used only when
///      this rule has an anchorTeamID.
///  @param platformBinary Whether the binary is an Apple platform binary, used to
///      match a "platform" anchor.
///  @return YES if the rule matches. Always NO for Exact rules, which are matched
///      via the rule table's hashed lookup rather than this path.
///
- (BOOL)matchesValue:(NSString*)value
              teamID:(NSString*)teamID
      platformBinary:(BOOL)platformBinary;

@end
