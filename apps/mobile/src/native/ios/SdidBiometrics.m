#import <React/RCTBridgeModule.h>

// Bridges the Swift SdidBiometrics class to the JS side. Never compiled —
// see ../ios/README.md.

@interface RCT_EXTERN_MODULE(SdidBiometrics, NSObject)

RCT_EXTERN_METHOD(capabilities:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(confirm:(NSString *)title
                  subtitle:(NSString *)subtitle
                  cancelLabel:(NSString *)cancelLabel
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(isScreenCompromised:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

@end
