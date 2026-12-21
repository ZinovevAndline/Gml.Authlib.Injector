/* SPDX-License-Identifier: AGPL-3.0-or-later */
package moe.yushi.authlibinjector.test;

import static org.junit.jupiter.api.Assertions.*;

import java.util.UUID;
import moe.yushi.authlibinjector.andline.AndlineProviderSessions;
import moe.yushi.authlibinjector.andline.AndlineSessionRouteRegistry.Provider;
import org.junit.jupiter.api.Test;

public class AndlineFormattedJoinTest {
    private static final String FORMAT = "http://127.0.0.1:23456/https/sessionserver.mojang.com/"
            + "session/minecraft/hasJoined?username=%s&serverId=%s%s";

    public static class Connection {
        public String getName() { return "PlayerTest"; }
    }

    @Test
    public void onlyTheMarkedConnectionMayReserveAndOnlyOnce() {
        for (Provider provider : Provider.values()) {
            Connection marked = new Connection();
            UUID id = UUID.randomUUID();
            Object[] args = {marked.getName(), "-abc123de9", "&ip=2001%3Adb8%3A%3A1"};
            AndlineProviderSessions.markConnection(marked, provider, id);
            AndlineProviderSessions.registerFormattedJoin(FORMAT, args, new Connection());
            assertFalse(AndlineProviderSessions.consume("-abc123de9", marked.getName()).isPresent());
            AndlineProviderSessions.registerFormattedJoin(FORMAT, args, marked);
            assertRoute(marked, provider, id);
            AndlineProviderSessions.registerFormattedJoin(FORMAT, args, marked);
            assertFalse(AndlineProviderSessions.consume("-abc123de9", marked.getName()).isPresent());
            AndlineProviderSessions.clearConnection(marked);
        }
    }

    private static void assertRoute(Connection connection, Provider provider, UUID id) {
        moe.yushi.authlibinjector.andline.AndlineSessionRouteRegistry.Route route =
                AndlineProviderSessions.consume("-abc123de9", connection.getName()).get();
        assertEquals(provider, route.provider());
        assertEquals(id, route.connectionId());
    }

    @Test
    public void anotherNameCannotAuthorizeEitherPlayer() {
        Connection connection = new Connection();
        AndlineProviderSessions.markConnection(connection, Provider.GML, UUID.randomUUID());
        AndlineProviderSessions.registerFormattedJoin(FORMAT, new Object[]{"OtherPlayer", "12a34", ""}, connection);
        assertFalse(AndlineProviderSessions.consume("12a34", "OtherPlayer").isPresent());
        assertFalse(AndlineProviderSessions.consume("12a34", connection.getName()).isPresent());
        AndlineProviderSessions.clearConnection(connection);
    }

    @Test
    public void unrelatedFormatAndExtraParametersCannotReserve() {
        Connection connection = new Connection();
        AndlineProviderSessions.markConnection(connection, Provider.MOJANG, UUID.randomUUID());
        Object[] args = {connection.getName(), "98a23", ""};
        AndlineProviderSessions.registerFormattedJoin(FORMAT.replace("127.0.0.1", "example.org"), args, connection);
        AndlineProviderSessions.registerFormattedJoin(FORMAT + "&extra=1", args, connection);
        args[2] = "&username=Other";
        AndlineProviderSessions.registerFormattedJoin(FORMAT, args, connection);
        assertFalse(AndlineProviderSessions.consume("98a23", connection.getName()).isPresent());
        AndlineProviderSessions.clearConnection(connection);
    }
}
