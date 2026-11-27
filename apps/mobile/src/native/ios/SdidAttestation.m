#import <React/RCTBridgeModule.h>

// Bridges the Swift SdidAttestation class to the JS side — same reason
// SdidKeyStore.m exists (RCT_EXTERN_MODULE/RCT_EXTERN_METHOD are
// Objective-C-only macros). Also never compiled — see ../ios/README.md.

@interface RCT_EXTERN_MODULE(SdidAttestation, NSObject)

RCT_EXTERN_METHOD(attest:(NSString *)nonce
                  keyAlias:(NSString *)keyAlias
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

@end
