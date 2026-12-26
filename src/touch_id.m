// LocalAuthentication verifies the user. No credentials enter or leave this bridge.
#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>

int nido_touch_id(int prompt) {
    @autoreleasepool {
        LAContext *context = [[LAContext alloc] init];
        context.localizedFallbackTitle = @"";
        context.touchIDAuthenticationAllowableReuseDuration = 0;
        LAPolicy policy = LAPolicyDeviceOwnerAuthenticationWithBiometrics;
        if (![context canEvaluatePolicy:policy error:nil] ||
            context.biometryType != LABiometryTypeTouchID) return 0;
        if (!prompt) return 1;
        dispatch_semaphore_t finished = dispatch_semaphore_create(0);
        __block BOOL accepted = NO;
        NSString *reason = prompt == 1 ? @"Activar Touch ID para la ventana de Nido" :
                                         @"Desbloquear la ventana de Nido";
        [context evaluatePolicy:policy localizedReason:reason reply:^(BOOL success, NSError *error) {
            accepted = success && !error;
            dispatch_semaphore_signal(finished);
        }];
        if (dispatch_semaphore_wait(finished, dispatch_time(DISPATCH_TIME_NOW, 45 * NSEC_PER_SEC))) {
            [context invalidate];
            return 0;
        }
        [context invalidate];
        return accepted ? 1 : 0;
    }
}

// Process accounting and power telemetry. Only the two Nido processes are
// sampled. Do not query arbitrary PIDs, collect command lines or enumerate apps.
#import <IOKit/ps/IOPowerSources.h>
#import <IOKit/ps/IOPSKeys.h>
#import <libproc.h>
#import <mach/mach_time.h>
#import <sys/resource.h>
#import <unistd.h>

struct NidoMetrics {
    uint64_t cpu_ns, ram_bytes;
    int32_t battery, on_battery, charging, thermal, low_power, sampled;
};

static int processSample(pid_t pid, struct NidoMetrics *s) {
    struct rusage_info_v2 info = {0};
    mach_timebase_info_data_t base;
    if (proc_pid_rusage(pid, RUSAGE_INFO_V2, (rusage_info_t *)&info) != 0 ||
        mach_timebase_info(&base) != KERN_SUCCESS || !base.denom) return 0;
    s->cpu_ns += (uint64_t)((info.ri_user_time + info.ri_system_time) *
                            (double)base.numer / base.denom);
    s->ram_bytes += info.ri_resident_size;
    return 1;
}

void nido_mac_metrics(struct NidoMetrics *s) {
    @autoreleasepool {
        s->sampled = processSample(getpid(), s);
        pid_t host = getppid();
        char name[PROC_PIDPATHINFO_MAXSIZE] = {0};
        if (s->sampled && host > 1 && proc_name(host, name, sizeof(name)) > 0 &&
            strcmp(name, "nido-app") == 0) s->sampled += processSample(host, s);
        NSProcessInfo *process = NSProcessInfo.processInfo;
        s->thermal = (int32_t)process.thermalState;
        if (@available(macOS 12.0, *)) s->low_power = process.lowPowerModeEnabled;
        s->battery = s->on_battery = s->charging = -1;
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
            if (desc[@kIOPSIsChargingKey]) s->charging = [desc[@kIOPSIsChargingKey] boolValue];
            break;
        }
        CFRelease(info);
    }
}
