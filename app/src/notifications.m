// The main .app owns notification permissions. Nothing from a wallet, peer or
// subprocess is displayed. The bridge accepts only a language and a small enum.
#import <AppKit/AppKit.h>
#import <UserNotifications/UserNotifications.h>

typedef void (*NidoEmit)(uint8_t);
static NidoEmit emitEvent;

@interface NidoAlertDelegate : NSObject <UNUserNotificationCenterDelegate>
@end
@implementation NidoAlertDelegate
- (void)userNotificationCenter:(UNUserNotificationCenter *)center
       willPresentNotification:(UNNotification *)notification
         withCompletionHandler:(void (^)(UNNotificationPresentationOptions))reply {
    if (@available(macOS 11.0, *)) {
        reply(UNNotificationPresentationOptionBanner);
    } else {
        reply(UNNotificationPresentationOptionNone);
    }
}
@end

static NidoAlertDelegate *delegate;
static UNUserNotificationCenter *center;

// Called once on AppKit's main thread. The observer remains active while the
// window is hidden. Distributed notifications can only trigger a lock.
void nido_register_events(NidoEmit emit) {
    emitEvent = emit;
    NSNotificationCenter *ws = NSWorkspace.sharedWorkspace.notificationCenter;
    for (NSNotificationName name in @[NSWorkspaceWillSleepNotification,
                                      NSWorkspaceScreensDidSleepNotification,
                                      NSWorkspaceSessionDidResignActiveNotification]) {
        [ws addObserverForName:name object:nil queue:nil usingBlock:^(__unused NSNotification *event) {
            emit('L');
        }];
    }
    [ws addObserverForName:NSWorkspaceDidWakeNotification object:nil queue:nil
        usingBlock:^(__unused NSNotification *event) { emit('W'); }];
    [NSDistributedNotificationCenter.defaultCenter
        addObserverForName:@"com.apple.screenIsLocked" object:nil queue:nil
        usingBlock:^(__unused NSNotification *event) { emit('L'); }];

    if ([NSBundle.mainBundle.bundleIdentifier isEqualToString:@"io.github.enriquegrx.nidoplusplus"]) {
        center = UNUserNotificationCenter.currentNotificationCenter;
        delegate = [[NidoAlertDelegate alloc] init];
        center.delegate = delegate;
    }
}

void nido_request_notices(void) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!center) {
            emitEvent('N');
            return;
        }
        [center requestAuthorizationWithOptions:UNAuthorizationOptionAlert
                              completionHandler:^(BOOL granted, NSError *error) {
            emitEvent(granted && !error ? 'Y' : 'N');
        }];
    });
}

void nido_notice(uint8_t kind, uint8_t english) {
    dispatch_async(dispatch_get_main_queue(), ^{
        if (!center) return;
        NSArray<NSString *> *messages = english
            ? @[@"VPN connection lost.", @"VPN connection restored.", @"Tor is unavailable.",
                @"No network peers connected.", @"Scan complete.", @"A verified update is ready.",
                @"New confirmed receipt.", @"Your node is ready.", @"Compact filters up to date."]
            : @[@"Se ha perdido la conexión VPN.", @"Se ha restablecido la conexión VPN.",
                @"Tor no está disponible.", @"Se ha perdido la conexión con todos los nodos.",
                @"Escaneo finalizado.", @"Hay una actualización verificada disponible.",
                @"Nuevo ingreso confirmado.", @"Tu nodo está listo.", @"Filtros compactos al día."];
        if (kind >= messages.count) return;
        UNMutableNotificationContent *content = [[UNMutableNotificationContent alloc] init];
        content.title = @"NIDO ++";
        content.body = messages[kind];
        // Replace an earlier notice for the same topic. Never queue stale alerts.
        NSString *identifier = [NSString stringWithFormat:@"nido.%d", kind == 1 ? 0 : kind];
        UNNotificationRequest *request =
            [UNNotificationRequest requestWithIdentifier:identifier content:content trigger:nil];
        [center addNotificationRequest:request withCompletionHandler:nil];
    });
}
