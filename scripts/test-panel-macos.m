// clang -fobjc-arc -fblocks -Iapp/src -framework AppKit -framework QuartzCore scripts/test-panel-macos.m -o /tmp/nido-panel-test
#import "mini.m"
int nido_vault_count(void){return 1;}
int main(void){
  @autoreleasepool{
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    mini=[[NidoMini alloc] init];
    for(int flags=0;flags<16;flags++){
      summary=@{@"details":@YES,@"en":@NO,@"panel":@(flags),@"version":@"1.8.0",
      @"labels":@[@"Sincronizando",@"Bloque · 123",@"6 nodos   XX",@"150 KB/s",@"CPU",@"RPC · Prueba",@"Electrum · Prueba",@"Tor · listo",@"VPN · conectado"],@"store":@[@"Filtros · 45%",@NO,@450],@"badge":@1};
      [mini refresh];refreshWidget();
      NSCAssert(widget.visible==!!(flags&1),@"widget");
      NSCAssert(mini.fields[4].hidden==!!(flags&2),@"resources");
      NSCAssert(mini.fields[6].hidden==!!(flags&4),@"clients");
      NSCAssert(mini.vaultInfo.hidden==!!(flags&8),@"vault");
      NSCAssert(NSMaxY(mini.meter.frame)<NSMinY(mini.actions[0].frame),@"overlap");
    }
    summary=nil;refreshWidget();NSCAssert(!widget,@"private");
    puts("PASS 16 panel configurations + redaction");
  }
}
