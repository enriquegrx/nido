// A native, non-activating panel. No web view, network access, credentials or
// keyboard monitor. The only possible actions are the fixed button tags.
extern int nido_vault_count(void);
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>

typedef void (*MiniAction)(uint8_t);
static MiniAction action;
static NSDictionary *summary;

@interface NidoMiniContent : NSVisualEffectView
@end
@implementation NidoMiniContent
- (BOOL)isFlipped { return YES; }
@end

@interface NidoMini : NSPanel
@property(nonatomic) NSTimeInterval dismissed;
@property(nonatomic, strong) NSArray<NSButton *> *actions;
@property(nonatomic, strong) NSTextField *vaultInfo;
@property(nonatomic, strong) NSTextField *storeInfo;
@property(nonatomic, strong) NSProgressIndicator *meter;
@property(nonatomic, strong) NSTextField *vpnNote;
@property(nonatomic, strong) NSArray<NSTextField *> *fields;
@property(nonatomic, strong) NSArray<NSBox *> *rules;
- (void)refresh;
@end
static NidoMini *mini;

@implementation NidoMini
- (BOOL)canBecomeKeyWindow { return YES; }
- (BOOL)canBecomeMainWindow { return NO; }
- (void)cancelOperation:(id)sender { [self orderOut:nil]; }
- (void)resignKeyWindow {
    [super resignKeyWindow];
    self.dismissed = NSProcessInfo.processInfo.systemUptime;
    [self orderOut:nil];
}
- (void)performButton:(NSButton *)sender {
    [self orderOut:nil];
    if (action) action((uint8_t)sender.tag);
}
- (instancetype)init {
    self = [super initWithContentRect:NSMakeRect(0,0,350,380)
        styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
        backing:NSBackingStoreBuffered defer:NO];
    if (!self) return nil;
    self.title = @"Mini NIDO ++";
    self.releasedWhenClosed = NO;
    self.level = NSPopUpMenuWindowLevel;
    self.collectionBehavior = NSWindowCollectionBehaviorTransient |
        NSWindowCollectionBehaviorMoveToActiveSpace | NSWindowCollectionBehaviorFullScreenAuxiliary;
    self.opaque = NO;
    self.backgroundColor = NSColor.clearColor;
    self.hasShadow = YES;
    self.hidesOnDeactivate = NO;
    self.animationBehavior = NSWindowAnimationBehaviorNone;
    NidoMiniContent *view = [[NidoMiniContent alloc] initWithFrame:self.contentView.bounds];
    view.material = NSVisualEffectMaterialPopover;
    view.blendingMode = NSVisualEffectBlendingModeBehindWindow;
    view.state = NSVisualEffectStateActive;
    view.wantsLayer = YES;
    view.layer.cornerRadius = 16;
    view.layer.masksToBounds = YES;
    self.contentView = view;

    NSImageView *logo = [NSImageView imageViewWithImage:NSApp.applicationIconImage];
    logo.frame = NSMakeRect(13, 10, 32, 32);
    logo.imageScaling = NSImageScaleProportionallyUpOrDown;
    [view addSubview:logo];
    NSMutableArray *rules = [NSMutableArray new];
    for (NSNumber *at in @[@47, @172, @283]) {
        NSBox *rule = [[NSBox alloc] initWithFrame:NSMakeRect(18, at.doubleValue, 314, 1)];
        rule.boxType = NSBoxSeparator;
        [view addSubview:rule];
        [rules addObject:rule];
    }
    self.rules = rules;
    NSMutableArray *fields = [NSMutableArray new];
    // Brand, status, header height, peers, traffic, process usage, four clients.
    CGFloat ys[] = {17, 18, 58, 84, 121, 145, 186, 210, 234, 258};
    for (NSInteger i = 0; i < 10; ++i) {
        NSTextField *f = [NSTextField labelWithString:i ? @"" : @"Mini NIDO ++"];
        f.frame = NSMakeRect(i == 1 ? 140 : i == 0 ? 49 : 18, ys[i],
                             i == 1 ? 192 : (i ? 314 : 90), 24);
        f.lineBreakMode = NSLineBreakByTruncatingTail;
        f.font = [NSFont systemFontOfSize:i == 0 ? 17 : i == 3 ? 15 : 13
                                  weight:i < 4 ? NSFontWeightSemibold : NSFontWeightRegular];
        if (i == 1) f.alignment = NSTextAlignmentRight;
        if (i == 4 || i == 5) {
            f.font = [NSFont monospacedDigitSystemFontOfSize:13 weight:NSFontWeightMedium];
            f.textColor = NSColor.secondaryLabelColor;
        }
        [fields addObject:f];
        [view addSubview:f];
    }
    self.fields = fields;
    NSMutableArray *buttons = [NSMutableArray new];
    for (NSNumber *tag in @[@('O'), @('K'), @('S'), @('E'), @('V'), @('P')]) {
        NSButton *b = [NSButton buttonWithTitle:@"" target:self action:@selector(performButton:)];
        b.tag = tag.intValue;
        b.bezelStyle = NSBezelStyleRounded;
        b.controlSize = NSControlSizeRegular;
        if (b.tag == 'O') b.bezelColor = NSColor.controlAccentColor;
        if (b.tag == 'E') {
            b.bordered = NO;
            b.contentTintColor = NSColor.systemRedColor;
            b.font = [NSFont systemFontOfSize:12 weight:NSFontWeightMedium];
        }
        [buttons addObject:b];
        [view addSubview:b];
    }
    self.actions = buttons;
    self.vaultInfo = [NSTextField labelWithString:@""];
    self.storeInfo = [NSTextField labelWithString:@""];
    self.meter = [[NSProgressIndicator alloc] initWithFrame:NSMakeRect(18,344,217,8)];
    self.meter.indeterminate = NO;
    self.meter.maxValue = 1000;
    self.meter.controlSize = NSControlSizeSmall;
    self.vaultInfo.frame = NSMakeRect(18,291,314,22);
    self.storeInfo.frame = NSMakeRect(18,320,219,21);
    self.storeInfo.font = [NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightMedium];
    self.storeInfo.lineBreakMode = NSLineBreakByTruncatingTail;
    [view addSubview:self.vaultInfo];
    [view addSubview:self.storeInfo];
    [view addSubview:self.meter];
    self.vpnNote = [NSTextField labelWithString:@""];
    self.vpnNote.frame = NSMakeRect(18, 317, 314, 18);
    self.vpnNote.alignment = NSTextAlignmentCenter;
    self.vpnNote.font = [NSFont systemFontOfSize:12];
    self.vpnNote.textColor = NSColor.secondaryLabelColor;
    [view addSubview:self.vpnNote];
    return self;
}
- (void)refresh {
    BOOL english = [summary[@"en"] boolValue], details = [summary[@"details"] boolValue];
    NSArray *rows = summary[@"labels"];
    if (rows.count != 9) return;
    id vpn = summary[@"vpn_action"];
    BOOL showVPN = details && [vpn isKindOfClass:NSString.class] && [vpn length] > 0;
    NSButton *quick = self.actions[4];
    quick.hidden = !showVPN;
    quick.title = showVPN ? vpn : @"";
    self.fields[0].stringValue = [@"NIDO ++ " stringByAppendingString:summary[@"version"]];
    self.fields[0].font = [NSFont systemFontOfSize:12 weight:NSFontWeightSemibold];
    self.vaultInfo.hidden = !details;
    int count = details ? nido_vault_count() : -1;
    self.vaultInfo.stringValue = !details ? @"" : [NSString stringWithFormat:
        english ? @"Cryptomator · FSKit mounts  %@" : @"Cryptomator · Bóvedas FSKit montadas  %@",
        count < 0 ? @"—" : @(count).stringValue];
    NSArray *store = summary[@"store"];
    BOOL show = details && [store isKindOfClass:NSArray.class] && store.count == 3;
    NSButton *pause = self.actions[5];
    pause.hidden = self.storeInfo.hidden = !show;
    self.storeInfo.stringValue = show ? store[0] : @"";
    self.meter.hidden = !show || ![store[2] isKindOfClass:NSNumber.class];
    if (!self.meter.hidden) self.meter.doubleValue = [store[2] doubleValue];
    BOOL paused = show && [store[1] boolValue];
    pause.tag = paused ? 'R' : 'P';
    pause.title = paused ? (english ? @"Resume" : @"Reanudar") : (english ? @"Pause" : @"Pausar");
    pause.frame = NSMakeRect(237,316,102,32);
    CGFloat offset = show ? 76 : 28;
    quick.frame = NSMakeRect(14, 286+offset, 322, 32);
    self.vpnNote.frame = NSMakeRect(18,317+offset,314,18);
    self.vpnNote.stringValue = showVPN ? summary[@"vpn_note"] : @"";
    self.vpnNote.hidden = self.vpnNote.stringValue.length == 0;
    CGFloat barY = details ? (showVPN ? (self.vpnNote.hidden ? 324 : 342) : 294)+offset : 54;
    NSRect frame = self.frame;
    CGFloat top = NSMaxY(frame);
    frame.size.height = barY + 78;
    frame.origin.y = top - frame.size.height;
    [self setFrame:frame display:NO];
    self.rules[1].hidden = self.rules[2].hidden = !details;
    for (NSInteger i = 1; i < 10; ++i) {
        NSTextField *f = self.fields[i];
        f.hidden = i > 1 && !details;
        f.stringValue = f.hidden ? @"" : rows[i-1];
        if (i >= 6 && !f.hidden) {
            NSRange gap = [f.stringValue rangeOfString:@" · "];
            if (gap.location != NSNotFound) {
                NSString *name = [f.stringValue substringToIndex:gap.location];
                NSString *status = [f.stringValue substringFromIndex:NSMaxRange(gap)];
                NSMutableParagraphStyle *style = [NSMutableParagraphStyle new];
                style.tabStops = @[[[NSTextTab alloc] initWithTextAlignment:NSTextAlignmentRight
                    location:307 options:@{}]];
                style.lineBreakMode = NSLineBreakByTruncatingTail;
                NSMutableAttributedString *line = [[NSMutableAttributedString alloc]
                    initWithString:[NSString stringWithFormat:@"%@\t%@", name, status]
                    attributes:@{NSParagraphStyleAttributeName:style, NSFontAttributeName:f.font,
                                 NSForegroundColorAttributeName:NSColor.secondaryLabelColor}];
                [line addAttribute:NSForegroundColorAttributeName value:NSColor.labelColor
                             range:NSMakeRange(0, name.length)];
                f.attributedStringValue = line;
            }
        }
    }
    NSArray *colors = @[NSColor.systemGreenColor, NSColor.systemOrangeColor,
                        NSColor.systemRedColor, NSColor.secondaryLabelColor];
    self.fields[1].textColor = colors[MIN(3, [summary[@"badge"] unsignedIntegerValue])];
    NSArray *titles = english
        ? @[@"Open NIDO ++", @"Lock", @"Shut down", @"Emergency exit"]
        : @[@"Abrir NIDO ++", @"Bloquear", @"Apagar", @"Salida de emergencia"];
    for (NSInteger i = 0; i < 4; ++i) {
        NSButton *b = self.actions[i];
        b.title = titles[i];
        b.frame = i < 3 ? NSMakeRect(10 + 110*i, barY, 110, 32)
                        : NSMakeRect(20, barY+36, 310, 23);
    }
    self.actions[1].enabled = [summary[@"can_lock"] boolValue];
    self.actions[3].toolTip = english ? @"Exit NIDO ++ only. Wallets and Cryptomator stay open."
                                     : @"Salir solo de NIDO ++. Las carteras y Cryptomator siguen abiertos.";
}
@end

// JSON contains localised labels generated from typed, allowlisted values
// by Rust. Copy before returning; all panel operations stay on AppKit.
void nido_mini_update(const char *json) {
    @autoreleasepool {
        NSData *bytes = [NSData dataWithBytes:json length:strlen(json)];
        NSDictionary *data = [NSJSONSerialization JSONObjectWithData:bytes options:0 error:nil];
        if (![data isKindOfClass:NSDictionary.class]) return;
        dispatch_async(dispatch_get_main_queue(), ^{
            summary = data;
            [mini refresh];
        });
    }
}
void nido_mini_hide(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [mini orderOut:nil];
        summary = nil;
        mini = nil;
    });
}
void nido_mini_toggle(MiniAction handler) {
    dispatch_async(dispatch_get_main_queue(), ^{
        // A second click on the menu icon can also cause resignKeyWindow.
        if (mini.visible) { [mini orderOut:nil]; return; }
        if (!summary || NSProcessInfo.processInfo.systemUptime - mini.dismissed < 0.18) return;
        action = handler;
        if (!mini) mini = [[NidoMini alloc] init];
        [mini refresh];
        NSPoint cursor = NSEvent.mouseLocation;
        NSScreen *screen = NSScreen.mainScreen;
        for (NSScreen *s in NSScreen.screens) {
            if (NSPointInRect(cursor, s.frame)) { screen = s; break; }
        }
        NSRect bounds = screen.visibleFrame;
        CGFloat left = MAX(NSMinX(bounds)+6,
            MIN(cursor.x - 175, NSMaxX(bounds) - 356));
        [mini setFrameTopLeftPoint:NSMakePoint(left, NSMaxY(bounds)-6)];
        [mini makeKeyAndOrderFront:nil];
    });
}
