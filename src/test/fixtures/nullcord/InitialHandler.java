package net.md_5.bungee.connection;
import moe.yushi.authlibinjector.andline.AndlineProviderSessions;
import moe.yushi.authlibinjector.andline.AndlineSessionRouteRegistry.Provider;
import java.util.UUID;
import java.util.Locale;
public class InitialHandler {
    public String getName() {return "ExampleUser";}
    private static final String FORMAT="https://sessionserver.mojang.com/session/minecraft/hasJoined?username=%s&serverId=%s%s";
    String build(int kind,String hash) {
        if(kind==1) return String.format(Locale.ROOT,FORMAT,getName(),hash,"&ip=127.0.0.1");
        if(kind==2) return FORMAT.formatted(getName(),hash,"");
        return String.format(FORMAT,getName(),hash,"");
    }
    public static void main(String[] args) {
        for(int i=0;i<3;i++) {
            InitialHandler h=new InitialHandler();
            UUID id=UUID.randomUUID();
            Provider p=i==1 ? Provider.MOJANG : Provider.GML;
            AndlineProviderSessions.markConnection(h,p,id);
            String hash="-123ab"+i;
            String url=h.build(i,hash);
            if(!url.startsWith("http://127.0.0.1:") || !url.contains("&serverId="+hash)) throw new AssertionError("URL");
            var r=AndlineProviderSessions.consume(hash,h.getName()).orElseThrow();
            if(!r.connectionId().equals(id)||r.provider()!=p) throw new AssertionError("owner");
            h.build(i,hash);
            if(AndlineProviderSessions.consume(hash,h.getName()).isPresent()) throw new AssertionError("replay");
        }
        System.out.println("OK formatted joins");
    }
}
