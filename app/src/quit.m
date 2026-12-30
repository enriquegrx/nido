// Fixed bundle IDs. Never launch an absent client or force a process to exit.
#import <AppKit/AppKit.h>
#import <sys/mount.h>
#import <unistd.h>

static NSArray<NSRunningApplication *> *clients(BOOL vault) {
    NSMutableArray *result = [NSMutableArray array];
    NSArray *ids = vault ? @[@"org.cryptomator"] : @[@"com.sparrowwallet.sparrow", @"Electrum"];
    for (NSString *identifier in ids) {
        for (NSRunningApplication *app in [NSRunningApplication runningApplicationsWithBundleIdentifier:identifier]) {
            if (!app.terminated) [result addObject:app];
        }
    }
    return result;
}

// Only disclose the number of FSKit mounts. Never read vault contents.
int nido_vault_count(void) {
    struct statfs *mounts = NULL;
    int count = getmntinfo(&mounts, MNT_NOWAIT);
    if (count <= 0) return -1;
    int found = 0;
    for (int i = 0; i < count; ++i)
        if (!strcmp(mounts[i].f_fstypename, "cryptomatorfs") && mounts[i].f_owner == getuid()) ++found;
    return found;
}

static NSPanel *progress;
static NSTextField *stage;
static void showStep(BOOL vault, BOOL request) {
    static NSTimeInterval started;
    if (request) started = NSProcessInfo.processInfo.systemUptime;
    if (!progress) {
        progress = [[NSPanel alloc] initWithContentRect:NSMakeRect(0,0,390,90)
            styleMask:NSWindowStyleMaskTitled | NSWindowStyleMaskNonactivatingPanel
            backing:NSBackingStoreBuffered defer:NO];
        progress.title = @"NIDO ++";
        progress.releasedWhenClosed = NO;
        stage = [NSTextField wrappingLabelWithString:@""];
        stage.frame = NSMakeRect(20,12,350,60);
        stage.font = [NSFont systemFontOfSize:14 weight:NSFontWeightMedium];
        [progress.contentView addSubview:stage];
        [progress center];
        [progress orderFrontRegardless];
    }
    BOOL en = [NSLocale.preferredLanguages.firstObject hasPrefix:@"en"];
    NSString *title = vault ? (en ? @"2/2 · Wallets closed · Checking Cryptomator" : @"2/2 · Carteras cerradas · Revisando Cryptomator")
                            : (en ? @"1/2 · Closing Sparrow and Electrum" : @"1/2 · Cerrando Sparrow y Electrum");
    stage.stringValue = [NSString stringWithFormat:@"%@\n%@ · %.0f s", title,
        en ? @"Check for prompts" : @"Atiende los avisos pendientes",
        MAX(0.,20.-(NSProcessInfo.processInfo.systemUptime-started))];
}

// Called from a worker. AppKit gets a turn between observations so confirmations
// and NSWorkspace termination events can be delivered.
int nido_client_step(int vault, int request) {
    __block int result = 0;
    dispatch_sync(dispatch_get_main_queue(), ^{
        showStep(vault, request);
        if (vault && clients(NO).count) { result = -1; return; }
        NSArray *apps = clients(vault);
        if (!apps.count) {
            if (vault && nido_vault_count() != 0) result = -1;
            if (vault) [progress orderOut:nil];
            return;
        }
        result = 1;
        if (!request) return;
        if (vault) {
            // Do not quit Cryptomator with an unrelated FSKit vault mounted.
            struct statfs *mounts = NULL;
            int count = getmntinfo(&mounts, MNT_NOWAIT);
            if (count <= 0) { result = -1; return; }
            for (int i = 0; i < count; ++i) {
                if (strcmp(mounts[i].f_fstypename, "cryptomatorfs")) continue;
                const char *path = mounts[i].f_mntonname;
                if (mounts[i].f_owner != getuid() ||
                    (strcmp(path, "/Volumes/Sparrow Vault") && strcmp(path, "/Volumes/Electrum Vault"))) {
                    result = -1;
                    return;
                }
            }
        }
        // Cryptomator handles normal vault locking and any busy-file prompt.
        for (NSRunningApplication *app in apps) [app terminate];
    });
    return result;
}

void nido_quit_warning(void) {
    dispatch_sync(dispatch_get_main_queue(), ^{
        BOOL en = [NSLocale.preferredLanguages.firstObject hasPrefix:@"en"];
        [progress orderOut:nil];
        NSAlert *alert = [[NSAlert alloc] init];
        alert.messageText = en ? @"Check your wallets and vaults" : @"Revisa las carteras y las bóvedas";
        alert.informativeText = en ?
          @"NIDO ++ will quit. A client is still open or a vault may be in use. Check Cryptomator before leaving the Mac." :
          @"NIDO ++ se apagará. Alguna aplicación sigue abierta o una bóveda puede estar en uso. Comprueba el bloqueo en Cryptomator antes de dejar el Mac.";
        [alert runModal];
    });
}
