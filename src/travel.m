// Travel mode signals: whether the current network path is expensive or
// constrained (Network.framework) and the internal battery state (IOKit).
// Only booleans and a percentage leave this file: no interface names, SSIDs,
// addresses or hardware identifiers are read or kept.
//
// Frameworks: Foundation, IOKit and Network. Compile with -fobjc-arc -fblocks.
#import <Foundation/Foundation.h>
#import <IOKit/ps/IOPowerSources.h>
#import <IOKit/ps/IOPSKeys.h>
#import <Network/Network.h>
#import <notify.h>
#import <os/lock.h>

struct NidoTravel {
    int32_t path_known, path_satisfied, expensive, constrained;
    int32_t battery, on_battery, low_power, warning;
};

static os_unfair_lock travelLock = OS_UNFAIR_LOCK_INIT;
static int32_t pathKnown, pathSatisfied, pathExpensive, pathConstrained;
// Strong references under ARC: they keep the monitor and observer alive.
static nw_path_monitor_t travelMonitor;
static id travelObserver;

// Starts watching once. `changed` runs on a private queue (or the posting
// thread for Low Power Mode) whenever the path or the power source changes, so
// the caller re-evaluates without waiting for its timer, screen locked or not.
void nido_travel_start(void (*changed)(void)) {
    static dispatch_once_t once;
    dispatch_once(&once, ^{
        dispatch_queue_t queue = dispatch_queue_create("nido.travel", DISPATCH_QUEUE_SERIAL);
        travelMonitor = nw_path_monitor_create();
        nw_path_monitor_set_queue(travelMonitor, queue);
        nw_path_monitor_set_update_handler(travelMonitor, ^(nw_path_t path) {
            int32_t satisfied = nw_path_get_status(path) == nw_path_status_satisfied;
            int32_t expensive = nw_path_is_expensive(path);
            int32_t constrained = 0;
            if (@available(macOS 10.15, *)) constrained = nw_path_is_constrained(path);
            os_unfair_lock_lock(&travelLock);
            pathKnown = 1;
            pathSatisfied = satisfied;
            pathExpensive = expensive;
            pathConstrained = constrained;
            os_unfair_lock_unlock(&travelLock);
            if (changed) changed();
        });
        nw_path_monitor_start(travelMonitor);

        int token;
        notify_register_dispatch(kIOPSNotifyPowerSource, &token, queue, ^(int t) {
            (void)t;
            if (changed) changed();
        });
        notify_register_dispatch(kIOPSNotifyLowBattery, &token, queue, ^(int t) {
            (void)t;
            if (changed) changed();
        });
        travelObserver = [NSNotificationCenter.defaultCenter
            addObserverForName:NSProcessInfoPowerStateDidChangeNotification
                        object:nil
                         queue:nil
                    usingBlock:^(NSNotification *note) {
                        (void)note;
                        if (changed) changed();
                    }];
    });
}

// Current state. -1 marks a battery value that cannot be read (no battery).
void nido_travel_sample(struct NidoTravel *s) {
    @autoreleasepool {
        os_unfair_lock_lock(&travelLock);
        s->path_known = pathKnown;
        s->path_satisfied = pathSatisfied;
        s->expensive = pathExpensive;
        s->constrained = pathConstrained;
        os_unfair_lock_unlock(&travelLock);

        s->low_power = 0;
        if (@available(macOS 12.0, *)) s->low_power = NSProcessInfo.processInfo.lowPowerModeEnabled;
        s->warning = IOPSGetBatteryWarningLevel() != kIOPSLowBatteryWarningNone;
        s->battery = s->on_battery = -1;
        CFTypeRef info = IOPSCopyPowerSourcesInfo();
        if (!info) return;
        NSArray *sources = CFBridgingRelease(IOPSCopyPowerSourcesList(info));
        for (id source in sources) {
            NSDictionary *desc = (__bridge NSDictionary *)IOPSGetPowerSourceDescription(
                info, (__bridge CFTypeRef)source);
            if (![desc[@kIOPSTypeKey] isEqual:@kIOPSInternalBatteryType]) continue;
            NSNumber *cur = desc[@kIOPSCurrentCapacityKey], *max = desc[@kIOPSMaxCapacityKey];
            if (cur && max.doubleValue > 0 && cur.doubleValue >= 0)
                s->battery = (int32_t)MIN(100.0, 0.5 + 100.0 * cur.doubleValue / max.doubleValue);
            if ([desc[@kIOPSPowerSourceStateKey] isEqual:@kIOPSBatteryPowerValue]) s->on_battery = 1;
            else if ([desc[@kIOPSPowerSourceStateKey] isEqual:@kIOPSACPowerValue]) s->on_battery = 0;
            break;
        }
        CFRelease(info);
    }
}
