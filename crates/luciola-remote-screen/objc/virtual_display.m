// Local Objective-C bridge for macOS HiDPI virtual displays via CoreGraphics
// CGVirtualDisplay private classes. Resolved dynamically via NSClassFromString
// so missing classes degrade honestly instead of crashing at dyld load time.

#import <CoreGraphics/CoreGraphics.h>
#import <Foundation/Foundation.h>
#import <stdbool.h>
#import <stdint.h>

@interface CGVirtualDisplayMode : NSObject
- (instancetype)initWithWidth:(unsigned int)width
                       height:(unsigned int)height
                  refreshRate:(double)refreshRate;
@end

@interface CGVirtualDisplaySettings : NSObject
@property(nonatomic, strong) NSArray<CGVirtualDisplayMode *> *modes;
@property(nonatomic) unsigned int hiDPI;
@end

@interface CGVirtualDisplayDescriptor : NSObject
@property(nonatomic, strong) dispatch_queue_t queue;
@property(nonatomic, copy) NSString *name;
@property(nonatomic) unsigned int maxPixelsWide;
@property(nonatomic) unsigned int maxPixelsHigh;
@property(nonatomic) CGSize sizeInMillimeters;
@property(nonatomic) unsigned int productID;
@property(nonatomic) unsigned int vendorID;
@property(nonatomic) unsigned int serialNum;
@property(nonatomic, copy) void (^terminationHandler)(id, id);
@end

@interface CGVirtualDisplay : NSObject
- (instancetype)initWithDescriptor:(CGVirtualDisplayDescriptor *)descriptor;
- (BOOL)applySettings:(CGVirtualDisplaySettings *)settings;
@property(nonatomic, readonly) CGDirectDisplayID displayID;
@end

@interface LRVirtualDisplayBox : NSObject
@property(nonatomic, strong) CGVirtualDisplay *display;
@property(nonatomic, strong) dispatch_queue_t queue;
@property(nonatomic, assign) BOOL terminated;
@end

@implementation LRVirtualDisplayBox
@end

void *lr_vd_create(const char *name_utf8,
                   uint32_t max_px_w,
                   uint32_t max_px_h,
                   uint32_t ppi,
                   uint32_t *out_display_id) {
    @autoreleasepool {
        Class descCls = NSClassFromString(@"CGVirtualDisplayDescriptor");
        Class dispCls = NSClassFromString(@"CGVirtualDisplay");
        if (!descCls || !dispCls) {
            return NULL;
        }

        LRVirtualDisplayBox *box = [[LRVirtualDisplayBox alloc] init];
        box.queue = dispatch_queue_create("cc.diyunc.luciola.virtual_display", DISPATCH_QUEUE_SERIAL);
        box.terminated = NO;

        CGVirtualDisplayDescriptor *desc = [[descCls alloc] init];
        desc.queue = box.queue;
        desc.name = name_utf8 ? [NSString stringWithUTF8String:name_utf8] : @"Luciola Virtual Display";
        desc.maxPixelsWide = max_px_w > 0 ? max_px_w : 3840;
        desc.maxPixelsHigh = max_px_h > 0 ? max_px_h : 2160;
        double safePpi = ppi >= 72 ? (double)ppi : 220.0;
        desc.sizeInMillimeters = CGSizeMake(
            ((double)desc.maxPixelsWide * 25.4) / safePpi,
            ((double)desc.maxPixelsHigh * 25.4) / safePpi
        );
        desc.productID = 0x10C1;
        desc.vendorID = 0x10C1;
        desc.serialNum = 0x0001;

        __weak LRVirtualDisplayBox *weakBox = box;
        desc.terminationHandler = ^(id _Nullable _display, id _Nullable _err) {
            (void)_display;
            (void)_err;
            LRVirtualDisplayBox *strongBox = weakBox;
            if (strongBox) {
                strongBox.terminated = YES;
            }
        };

        CGVirtualDisplay *display = [[dispCls alloc] initWithDescriptor:desc];
        if (!display || display.displayID == 0) {
            return NULL;
        }
        box.display = display;
        if (out_display_id) {
            *out_display_id = display.displayID;
        }
        return (void *)CFBridgingRetain(box);
    }
}

bool lr_vd_configure(void *handle,
                     uint32_t logical_w,
                     uint32_t logical_h,
                     double refresh_hz,
                     bool hi_dpi) {
    if (!handle || logical_w == 0 || logical_h == 0) {
        return false;
    }
    @autoreleasepool {
        Class modeCls = NSClassFromString(@"CGVirtualDisplayMode");
        Class settingsCls = NSClassFromString(@"CGVirtualDisplaySettings");
        if (!modeCls || !settingsCls) {
            return false;
        }
        LRVirtualDisplayBox *box = (__bridge LRVirtualDisplayBox *)handle;
        if (!box.display || box.terminated) {
            return false;
        }
        double hz = refresh_hz >= 24.0 ? refresh_hz : 60.0;
        CGVirtualDisplayMode *mode = [[modeCls alloc] initWithWidth:logical_w
                                                             height:logical_h
                                                        refreshRate:hz];
        CGVirtualDisplaySettings *settings = [[settingsCls alloc] init];
        settings.hiDPI = hi_dpi ? 1u : 0u;
        settings.modes = mode ? @[ mode ] : @[];
        return [box.display applySettings:settings] ? true : false;
    }
}

bool lr_vd_is_terminated(void *handle) {
    if (!handle) {
        return true;
    }
    @autoreleasepool {
        LRVirtualDisplayBox *box = (__bridge LRVirtualDisplayBox *)handle;
        return box.terminated ? true : false;
    }
}

void lr_vd_destroy(void *handle) {
    if (!handle) {
        return;
    }
    @autoreleasepool {
        LRVirtualDisplayBox *box = (LRVirtualDisplayBox *)CFBridgingRelease(handle);
        box.display = nil;
    }
}
