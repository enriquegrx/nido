// The caller validates the address and Bitcoin network. The data never
// leaves the local process, even on a Mac with no available GPU renderer.
#import <Foundation/Foundation.h>
#import <CoreImage/CoreImage.h>
#import <CoreGraphics/CoreGraphics.h>
#include <stdint.h>

// Check all 49 modules, not just a run of black pixels in the final row.
static BOOL finder(const uint8_t *pixels, size_t side, size_t x0, size_t y0) {
    for (size_t y = 0; y < 7; ++y) {
        for (size_t x = 0; x < 7; ++x) {
            BOOL black = !x || !y || x == 6 || y == 6 ||
                (x >= 2 && x <= 4 && y >= 2 && y <= 4);
            if ((pixels[(y0+y)*side+x0+x] < 128) != black) return NO;
        }
    }
    return YES;
}

static BOOL raster(CIImage *image, size_t side, uint8_t *pixels) {
    // CIQRCodeGenerator normally has a CGImage backing. CIContext can
    // be unavailable on headless, restricted or software-only systems.
    CGImageRef backing = image.CGImage;
    if (!backing) {
        CIContext *ctx = [CIContext contextWithOptions:nil];
        if (!ctx) return NO;
        backing = [ctx createCGImage:image fromRect:image.extent];
    } else {
        CGImageRetain(backing);
    }
    if (!backing) return NO;
    CGColorSpaceRef gray = CGColorSpaceCreateDeviceGray();
    CGContextRef ctx = CGBitmapContextCreate(pixels, side, side, 8, side, gray, (CGBitmapInfo)kCGImageAlphaNone);
    CGColorSpaceRelease(gray);
    if (!ctx) {
        CGImageRelease(backing);
        return NO;
    }
    CGRect rect = CGRectMake(0, 0, side, side);
    CGContextSetGrayFillColor(ctx, 1, 1);
    CGContextFillRect(ctx, rect);
    CGContextSetInterpolationQuality(ctx, kCGInterpolationNone);
    CGContextDrawImage(ctx, rect, backing);
    CGContextRelease(ctx);
    CGImageRelease(backing);
    return YES;
}

int nido_address_qr(const uint8_t *bytes, size_t count, uint8_t *result, size_t capacity) {
    @autoreleasepool {
        if (!bytes || !count || count > 100 || !result) return 0;
        @try {
            CIFilter *qr = [CIFilter filterWithName:@"CIQRCodeGenerator"];
            [qr setValue:[NSData dataWithBytes:bytes length:count] forKey:@"inputMessage"];
            [qr setValue:@"M" forKey:@"inputCorrectionLevel"];
            CIImage *image = qr.outputImage;
            if (!image) return 0;
            CGRect rect = image.extent;
            if (rect.size.width != rect.size.height || rect.size.width > 96 ||
                rect.size.width < 21) return 0;
            size_t side = (size_t)rect.size.width;
            uint8_t pixels[96 * 96];
            if (side * side > capacity || !raster(image, side, pixels)) return 0;
            size_t border = 0;
            while (border < side && pixels[border*side+border] > 127) border++;
            if (border > 6 || side < 21 + 2*border) return 0;
            size_t far = side - 7 - border;
            BOOL top = finder(pixels, side, far, border);
            BOOL bottom = finder(pixels, side, far, far);
            if (top == bottom || !finder(pixels, side, border, border) ||
                !finder(pixels, side, border, far)) return 0;
            for (size_t y = 0; y < side; ++y)
                for (size_t x = 0; x < side; ++x)
                    result[y*side+x] = pixels[(top ? y : side-1-y)*side+x] < 128;
            return (int)side;
        } @catch (NSException *exception) {
            return 0;
        }
    }
}
