#import <React/RCTBridgeModule.h>

// Bridges the Swift SdidFaceCapture class to the JS side. Never compiled —
// see ../ios/README.md.

@interface RCT_EXTERN_MODULE(SdidFaceCapture, NSObject)

RCT_EXTERN_METHOD(capture:(NSString *)instruction
                  cancelLabel:(NSString *)cancelLabel
                  resolve:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

RCT_EXTERN_METHOD(release:(RCTPromiseResolveBlock)resolve
                  reject:(RCTPromiseRejectBlock)reject)

@end
