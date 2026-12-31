// A native, non-activating panel. No web view, network access, credentials or
// keyboard monitor. The only possible actions are the fixed button tags.
extern int nido_vault_count(void);
#import <AppKit/AppKit.h>
#import <QuartzCore/QuartzCore.h>
#import <math.h>

typedef void (*MiniAction)(uint8_t);
static MiniAction action;
static NSDictionary *summary;

// Measured download rates (bytes/s) reported by the sidecar. Memory only,
// discarded on lock, discreet mode or hide. Never written anywhere.
#define NIDO_RATE_SAMPLES 40
static double rates[NIDO_RATE_SAMPLES];
static NSInteger rateCount;
static void recordRate(void) {
    id rate = summary[@"rate"];
    if (![summary[@"details"] boolValue]) { rateCount = 0; return; }
    if (![rate isKindOfClass:NSNumber.class]) return;
    if (rateCount == NIDO_RATE_SAMPLES) {
        memmove(rates, rates + 1, sizeof(double) * (NIDO_RATE_SAMPLES - 1));
        rateCount--;
    }
    rates[rateCount++] = MAX(0, [rate doubleValue]);
}

// Filter ETA: moving average of the finish times predicted by the sidecar's
// measured estimates. Nothing is shown until NIDO_ETA_MIN real samples exist.
// Memory only; cleared on lock, discreet mode, pause, a gap or a step back.
#define NIDO_ETA_SAMPLES 10
#define NIDO_ETA_MIN 5
static NSTimeInterval etaFinish[NIDO_ETA_SAMPLES];
static NSInteger etaCount;
static NSTimeInterval etaLastAt;
static NSInteger etaLastPct = -1;
static void clearEta(void) { etaCount = 0; etaLastAt = 0; etaLastPct = -1; }
static void recordEta(void) {
    id eta = summary[@"eta_secs"];
    NSArray *store = summary[@"store"];
    id pct = [store isKindOfClass:NSArray.class] && store.count == 3 ? store[2] : nil;
    if (![summary[@"details"] boolValue] || ![eta isKindOfClass:NSNumber.class] ||
        ![pct isKindOfClass:NSNumber.class]) { clearEta(); return; }
    NSTimeInterval now = NSProcessInfo.processInfo.systemUptime;
    // The sidecar reports every six seconds. A long gap means sleep or a stall.
    if (etaCount && (now - etaLastAt > 20 || [pct integerValue] < etaLastPct)) clearEta();
    // Several updates within one interval are not new measurements.
    if (etaCount && now - etaLastAt < 4) return;
    if (etaCount == NIDO_ETA_SAMPLES) {
        memmove(etaFinish, etaFinish + 1, sizeof(NSTimeInterval) * (NIDO_ETA_SAMPLES - 1));
        etaCount--;
    }
    etaFinish[etaCount++] = now + MAX(0, [eta doubleValue]);
    etaLastAt = now;
    etaLastPct = [pct integerValue];
}
static NSString *etaText(BOOL english) {
    if (!etaCount) return nil;
    if (etaCount < NIDO_ETA_MIN)
        return english ? @"Time left · estimating…" : @"Tiempo restante · calculando…";
    NSTimeInterval sum = 0;
    for (NSInteger i = 0; i < etaCount; ++i) sum += etaFinish[i];
    long secs = lround(MAX(0, sum / etaCount - NSProcessInfo.processInfo.systemUptime));
    NSString *value = secs < 60 ? @"<1 min"
        : secs < 3600 ? [NSString stringWithFormat:@"~%ld min", (secs + 59) / 60]
        : [NSString stringWithFormat:@"~%ld h %ld min", secs / 3600, secs % 3600 / 60];
    return [(english ? @"Time left " : @"Tiempo restante ") stringByAppendingString:value];
}

@interface NidoSparkline : NSView
@end
@implementation NidoSparkline
- (void)drawRect:(NSRect)dirty {
    if (rateCount < 2) return;  // No line until two real samples exist.
    double top = 0;
    for (NSInteger i = 0; i < rateCount; ++i) top = MAX(top, rates[i]);
    NSRect b = NSInsetRect(self.bounds, 1, 2);
    CGFloat step = b.size.width / (NIDO_RATE_SAMPLES - 1);
    CGFloat x0 = NSMaxX(b) - step * (rateCount - 1);
    NSBezierPath *line = [NSBezierPath bezierPath];
    for (NSInteger i = 0; i < rateCount; ++i) {
        CGFloat y = NSMinY(b) + (top > 0 ? rates[i] / top : 0) * b.size.height;
        NSPoint p = NSMakePoint(x0 + step * i, y);
        if (i) [line lineToPoint:p]; else [line moveToPoint:p];
    }
    NSBezierPath *fill = [line copy];
    [fill lineToPoint:NSMakePoint(NSMaxX(b), NSMinY(b))];
    [fill lineToPoint:NSMakePoint(x0, NSMinY(b))];
    [fill closePath];
    [[NSColor.controlAccentColor colorWithAlphaComponent:0.18] setFill];
    [fill fill];
    [NSColor.controlAccentColor setStroke];
    line.lineWidth = 1.4;
    [line stroke];
}
@end

// Session-only contents, never saved to defaults or shared with another process.
static NSPanel *widget;
static NidoSparkline *widgetGraph;
static void refreshWidget(void) {
    NSArray *rows = summary[@"labels"];
    if (![summary[@"details"] boolValue] || !([summary[@"panel"] intValue] & 1) || rows.count != 9) {
        [widget orderOut:nil];
        widget = nil;
        widgetGraph = nil;
        return;
    }
    if (!widget) {
        widget = [[NSPanel alloc] initWithContentRect:NSMakeRect(0,0,254,144)
            styleMask:NSWindowStyleMaskBorderless | NSWindowStyleMaskNonactivatingPanel
            backing:NSBackingStoreBuffered defer:NO];
        widget.releasedWhenClosed = NO;
        widget.opaque = NO;
        widget.hasShadow = YES;
        widget.backgroundColor = NSColor.clearColor;
        widget.level = NSNormalWindowLevel-1;
        widget.movableByWindowBackground = YES;
        widget.hidesOnDeactivate = NO;
        widget.collectionBehavior = NSWindowCollectionBehaviorCanJoinAllSpaces | NSWindowCollectionBehaviorStationary;
        NSVisualEffectView *surface = [[NSVisualEffectView alloc] initWithFrame:widget.contentView.bounds];
        surface.material = NSVisualEffectMaterialHUDWindow;
        surface.state = NSVisualEffectStateActive;
        surface.wantsLayer = YES;
        surface.layer.cornerRadius = 19;
        surface.layer.masksToBounds = YES;
        widget.contentView = surface;
        NSRect bounds = NSScreen.mainScreen.visibleFrame;
        [widget setFrameTopLeftPoint:NSMakePoint(NSMaxX(bounds)-274,NSMaxY(bounds)-22)];
        [widget setFrameAutosaveName:@"NidoDashboard18"];
        [widget orderFrontRegardless];
    }
    // Rows follow the same choices as the menu panel: 2 hides resources and
    // traffic, 4 hides RPC/Electrum activity, 8 hides Cryptomator.
    int flags = [summary[@"panel"] intValue];
    BOOL english = [summary[@"en"] boolValue];
    BOOL resources = !(flags & 2), clients = !(flags & 4), vault = !(flags & 8);
    NSMutableArray *lines = [NSMutableArray arrayWithObjects:
        [@"NIDO ++   ·   " stringByAppendingString:rows[0]], rows[1],
        [rows[2] componentsSeparatedByString:@"   "].firstObject, nil];
    NSInteger graphLine = -1;
    if (resources) {
        graphLine = lines.count;
        [lines addObject:[rows[3] componentsSeparatedByString:@"  ·  "].firstObject];
    }
    [lines addObject:rows[8]];
    [lines addObject:rows[7]];
    if (vault) {
        int count = nido_vault_count();
        [lines addObject:[NSString stringWithFormat:english ? @"Cryptomator · %@ mounted"
                                                            : @"Cryptomator · %@ montadas",
                          count < 0 ? @"—" : @(count).stringValue]];
    }
    if (clients) {
        // App presence and protocol activity are independent observations.
        for (NSString *identifier in @[@"com.sparrowwallet.sparrow", @"Electrum"]) {
            BOOL live = [NSRunningApplication runningApplicationsWithBundleIdentifier:identifier].count > 0;
            NSString *label = [identifier isEqualToString:@"Electrum"] ? @"Electrum" : @"Sparrow";
            NSString *status = live ? (english ? @"open" : @"abierta") : (english ? @"not detected" : @"sin detectar");
            [lines addObject:[NSString stringWithFormat:@"%@ · %@",label,status]];
        }
        [lines addObject:rows[5]];
        [lines addObject:rows[6]];
    }
    id store = summary[@"store"];
    if ([store isKindOfClass:NSArray.class] && [store count] == 3) {
        [lines addObject:store[0]];
        NSString *eta = etaText(english);
        if (eta) [lines addObject:eta];
    }
    NSView *surface = widget.contentView;
    for (NSView *old in [surface.subviews copy]) [old removeFromSuperview];
    CGFloat height = 18 + 21 * lines.count + 6;
    NSRect frame = widget.frame;
    CGFloat top = NSMaxY(frame);
    frame.size.height = height;
    frame.origin.y = top - height;
    [widget setFrame:frame display:NO];
    surface.frame = NSMakeRect(0, 0, frame.size.width, height);
    for (NSInteger i = 0; i < (NSInteger)lines.count; ++i) {
        CGFloat y = height - 14 - (i + 1) * 21 - (i ? 3 : 0);
        NSTextField *f = [NSTextField labelWithString:lines[i]];
        f.frame = NSMakeRect(16, y, i == graphLine ? 120 : 222, i == 1 ? 24 : 20);
        f.lineBreakMode = NSLineBreakByTruncatingTail;
        f.font = [NSFont monospacedDigitSystemFontOfSize:i == 1 ? 17 : (i > 2 ? 11 : 12)
                                                   weight:i < 3 ? NSFontWeightSemibold : NSFontWeightRegular];
        f.textColor = i == 0 ? NSColor.systemOrangeColor
                             : i > 2 ? NSColor.secondaryLabelColor : NSColor.labelColor;
        [surface addSubview:f];
        if (i == graphLine) {
            widgetGraph = [[NidoSparkline alloc] initWithFrame:NSMakeRect(140, y + 1, 98, 18)];
            [surface addSubview:widgetGraph];
        }
    }
    if (graphLine < 0) widgetGraph = nil;
}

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
@property(nonatomic, strong) NSTextField *etaInfo;
@property(nonatomic, strong) NSProgressIndicator *meter;
@property(nonatomic, strong) NSTextField *vpnNote;
@property(nonatomic, strong) NSArray<NSTextField *> *fields;
@property(nonatomic, strong) NSArray<NSBox *> *rules;
@property(nonatomic, strong) NidoSparkline *graph;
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
// Copies only the allowlisted labels already visible in the panel, honouring
// the chosen rows. No peer countries, addresses, wallets or identifiers.
- (void)copyDiagnostics:(NSButton *)sender {
    NSArray *rows = summary[@"labels"];
    if (![summary[@"details"] boolValue] || rows.count != 9) return;
    BOOL english = [summary[@"en"] boolValue];
    int flags = [summary[@"panel"] intValue];
    NSMutableArray *out = [NSMutableArray arrayWithObjects:
        [@"NIDO ++ " stringByAppendingString:summary[@"version"]], rows[0], rows[1],
        [rows[2] componentsSeparatedByString:@"   "].firstObject, nil];
    if (!(flags & 2)) { [out addObject:rows[3]]; [out addObject:rows[4]]; }
    if (!(flags & 4)) { [out addObject:rows[5]]; [out addObject:rows[6]]; }
    [out addObject:rows[7]];
    [out addObject:rows[8]];
    if (!(flags & 8)) {
        int count = nido_vault_count();
        [out addObject:[@"Cryptomator · " stringByAppendingString:count < 0 ? @"—" : @(count).stringValue]];
    }
    id store = summary[@"store"];
    if ([store isKindOfClass:NSArray.class] && [store count] == 3) {
        [out addObject:store[0]];
        NSString *eta = etaCount >= NIDO_ETA_MIN ? etaText(english) : nil;
        if (eta) [out addObject:eta];
    }
    NSPasteboard *board = NSPasteboard.generalPasteboard;
    [board clearContents];
    [board setString:[out componentsJoinedByString:@"\n"] forType:NSPasteboardTypeString];
    sender.title = english ? @"✓ Copied" : @"✓ Copiado";
    dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{
        [mini refresh];
    });
}
- (void)performButton:(NSButton *)sender {
    if (sender.tag == 'D') { [self copyDiagnostics:sender]; return; }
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
    for (NSNumber *tag in @[@('O'), @('K'), @('S'), @('E'), @('V'), @('P'), @('D')]) {
        NSButton *b = [NSButton buttonWithTitle:@"" target:self action:@selector(performButton:)];
        b.tag = tag.intValue;
        b.bezelStyle = NSBezelStyleRounded;
        b.controlSize = NSControlSizeRegular;
        if (b.tag == 'O') b.bezelColor = NSColor.controlAccentColor;
        if (b.tag == 'E' || b.tag == 'D') {
            b.bordered = NO;
            b.contentTintColor = b.tag == 'E' ? NSColor.systemRedColor : NSColor.secondaryLabelColor;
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
    self.etaInfo = [NSTextField labelWithString:@""];
    self.etaInfo.font = [NSFont monospacedDigitSystemFontOfSize:11 weight:NSFontWeightRegular];
    self.etaInfo.textColor = NSColor.secondaryLabelColor;
    self.etaInfo.lineBreakMode = NSLineBreakByTruncatingTail;
    [view addSubview:self.etaInfo];
    self.vpnNote = [NSTextField labelWithString:@""];
    self.vpnNote.frame = NSMakeRect(18, 317, 314, 18);
    self.vpnNote.alignment = NSTextAlignmentCenter;
    self.vpnNote.font = [NSFont systemFontOfSize:12];
    self.vpnNote.textColor = NSColor.secondaryLabelColor;
    [view addSubview:self.vpnNote];
    // Next to the traffic line (field 4, y 121 in this flipped view).
    self.graph = [[NidoSparkline alloc] initWithFrame:NSMakeRect(246, 124, 86, 18)];
    [view addSubview:self.graph];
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
    int flags = [summary[@"panel"] intValue];
    BOOL resources=!(flags&2), clients=!(flags&4), vault=!(flags&8);
    CGFloat dy= (resources?0:54)+(clients?0:48);
    self.rules[1].frame=NSMakeRect(18,172-(resources?0:54),314,1);
    self.rules[2].frame=NSMakeRect(18,283-dy,314,1);
    self.vaultInfo.frame=NSMakeRect(18,291-dy,314,22);
    if (!vault) dy+=28;
    self.storeInfo.frame=NSMakeRect(18,320-dy,219,21);
    self.meter.frame=NSMakeRect(18,344-dy,217,8);
    self.vaultInfo.hidden = !details || !vault;
    int count = details && vault ? nido_vault_count() : -1;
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
    pause.frame = NSMakeRect(237,316-dy,102,32);
    pause.toolTip = paused ? (english ? @"Resume filter download." : @"Reanudar la descarga de filtros.")
                           : (english ? @"Pause filter download." : @"Pausar la descarga de filtros.");
    // Only while filters advance and after real measurements (see recordEta).
    NSString *eta = show ? etaText(english) : nil;
    self.etaInfo.hidden = !eta;
    self.etaInfo.stringValue = eta ?: @"";
    self.etaInfo.frame = NSMakeRect(18,354-dy,217,16);
    self.etaInfo.toolTip = !eta ? nil : etaCount < NIDO_ETA_MIN
        ? [NSString stringWithFormat:english ? @"%ld of %d measured samples collected."
                                             : @"%ld de %d muestras medidas.", (long)etaCount, NIDO_ETA_MIN]
        : [NSString stringWithFormat:english ? @"Moving average of %ld measured samples of filter progress."
                                             : @"Media móvil de %ld muestras medidas del avance de los filtros.",
                                     (long)etaCount];
    CGFloat offset = (show ? (eta ? 94 : 76) : 28)-dy;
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
    self.graph.hidden = !details || !resources;
    self.fields[4].frame = NSMakeRect(18, 121, self.graph.hidden ? 314 : 224, 24);
    [self.graph setNeedsDisplay:YES];
    NSArray *colors = @[NSColor.systemGreenColor, NSColor.systemOrangeColor,
                        NSColor.systemRedColor, NSColor.secondaryLabelColor];
    NSArray *tones = summary[@"tones"];
    if (![tones isKindOfClass:NSArray.class] || tones.count != 2 ||
        ![tones[0] isKindOfClass:NSNumber.class] || ![tones[1] isKindOfClass:NSNumber.class])
        tones = @[@3, @3];
    self.fields[4].toolTip = english ? @"Bitcoin download and observed upload on continuing external TCP connections."
                                     : @"Descarga de Bitcoin y subida observada en conexiones TCP externas que siguen abiertas.";
    self.fields[9].toolTip = [tones[1] intValue] != 0 ? nil : english
        ? @"Tunnel active. Check the verified route count in NIDO ++."
        : @"Túnel activo. Consulta el recuento de rutas verificadas en NIDO ++.";
    for (NSInteger i = 1; i < 10; ++i) {
        NSTextField *f = self.fields[i];
        if(i>=6) f.frame=NSMakeRect(18,186+24*(i-6)-(resources?0:54)-(clients?0:48),314,24);
        f.hidden = (i > 1 && !details) || ((i==4||i==5)&&!resources) || ((i==6||i==7)&&!clients);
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
                if (i >= 8) {
                    NSUInteger tone = MIN(3u, [tones[i-8] unsignedIntValue]);
                    [line addAttribute:NSForegroundColorAttributeName value:colors[tone]
                                 range:NSMakeRange(name.length + 1, status.length)];
                }
                f.attributedStringValue = line;
            }
        }
    }
    self.fields[1].textColor = colors[MIN(3, [summary[@"badge"] unsignedIntegerValue])];
    NSArray *titles = english
        ? @[@"Open NIDO ++", @"Lock", @"Shut down", @"Emergency exit"]
        : @[@"Abrir NIDO ++", @"Bloquear", @"Apagar", @"Salida de emergencia"];
    for (NSInteger i = 0; i < 4; ++i) {
        NSButton *b = self.actions[i];
        b.title = titles[i];
        b.frame = i < 3 ? NSMakeRect(10 + 110*i, barY, 110, 32)
                        : NSMakeRect(20, barY+36, details ? 190 : 310, 23);
    }
    NSButton *diagnose = self.actions[6];
    diagnose.hidden = !details;
    diagnose.title = english ? @"Copy diagnostics" : @"Copiar diagnóstico";
    diagnose.frame = NSMakeRect(212, barY+36, 124, 23);
    diagnose.toolTip = english ? @"Copies only the visible status rows, without countries or wallets."
                               : @"Copia solo las filas de estado visibles, sin países ni carteras.";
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
            recordRate();
            recordEta();
            refreshWidget();
            [widgetGraph setNeedsDisplay:YES];
            [mini refresh];
        });
    }
}
void nido_mini_hide(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        [mini orderOut:nil];
        summary = nil;
        rateCount = 0;
        clearEta();
        refreshWidget();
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
