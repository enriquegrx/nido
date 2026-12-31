// clang -fobjc-arc -fblocks -Iapp/src -framework AppKit -framework QuartzCore scripts/test-panel-macos.m -o /tmp/nido-panel-test
#import "mini.m"
int nido_vault_count(void){return 1;}
int main(void){
  @autoreleasepool{
    [NSApplication sharedApplication];
    [NSApp setActivationPolicy:NSApplicationActivationPolicyAccessory];
    mini=[[NidoMini alloc] init];
    for(int flags=0;flags<16;flags++){
      summary=@{@"details":@YES,@"en":@NO,@"panel":@(flags),@"version":@"1.8.5",
      @"labels":@[@"Sincronizando",@"Bloque · 123",@"6 nodos   XX",@"150 KB/s",@"CPU",@"RPC · Prueba",@"Electrum · Prueba",@"Tor · listo",@"VPN · conectado"],@"eta_secs":@110,@"store":@[@"Filtros · 45%",@NO,@450],@"badge":@1};
      clearEta();recordEta();
      NSCAssert([etaText(NO) containsString:@"calculando"],@"no premature estimate");
      for(int i=1;i<5;i++){etaLastAt-=6;recordEta();}
      NSCAssert([etaText(NO) containsString:@"2 min"],@"estimate");
      [mini refresh];refreshWidget();
      NSCAssert(widget.visible==!!(flags&1),@"widget");
      NSCAssert(mini.fields[4].hidden==!!(flags&2),@"resources");
      NSCAssert(mini.fields[6].hidden==!!(flags&4),@"clients");
      NSCAssert(mini.vaultInfo.hidden==!!(flags&8),@"vault");
      NSCAssert(NSMaxY(mini.meter.frame)<NSMinY(mini.actions[0].frame),@"overlap");
    }
    summary=nil;recordEta();NSCAssert(!etaText(YES),@"private estimate");refreshWidget();NSCAssert(!widget,@"private");
    puts("PASS 16 panel configurations + redaction");
  }
}
