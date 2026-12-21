/*
 * ANDLINE extensions to authlib-injector.
 * Copyright (C) 2026 ANDLINE contributors.
 * SPDX-License-Identifier: AGPL-3.0-or-later
 */
package moe.yushi.authlibinjector.andline;

import static org.objectweb.asm.Opcodes.ACC_STATIC;
import static org.objectweb.asm.Opcodes.ALOAD;
import static org.objectweb.asm.Opcodes.DUP2;
import static org.objectweb.asm.Opcodes.INVOKESTATIC;
import static org.objectweb.asm.Opcodes.ASM9;
import static org.objectweb.asm.Opcodes.DUP;
import static org.objectweb.asm.Opcodes.INVOKEVIRTUAL;
import static org.objectweb.asm.Opcodes.SWAP;

import java.util.Optional;
import moe.yushi.authlibinjector.transform.TransformContext;
import moe.yushi.authlibinjector.transform.TransformUnit;
import org.objectweb.asm.ClassVisitor;
import org.objectweb.asm.MethodVisitor;

/**
 * Capture the real session hash in Bungee InitialHandler, after the encrypted
 * handshake is proven and before the authoritative hasJoined HTTP request.
 *
 * This is opt-in and version-specific. Unsupported proxy bytecode must fail
 * closed, never route using a pre-login nickname or virtual host alone.
 */
public final class AndlineEncryptedHandshakeTransformUnit implements TransformUnit {
    @Override
    public Optional<ClassVisitor> transform(ClassLoader loader, String className,
            ClassVisitor writer, TransformContext context) {
        if (!"net.md_5.bungee.connection.InitialHandler".equals(className)) {
            return Optional.empty();
        }

        // Waterfall reads waterfall.auth.url in <clinit>. The instance method
        // loads a field, so it never sees the URL literal itself. Identify the
        // original template at class scope; the callback checks the actual
        // loopback format again before touching any pending connection.
        boolean hasJoinedTemplate = context.getStringConstants().contains(
                "https://sessionserver.mojang.com/session/minecraft/hasJoined?username=%s&serverId=%s%s");

        return Optional.of(new ClassVisitor(ASM9, writer) {
            @Override
            public MethodVisitor visitMethod(int access, String name, String descriptor,
                    String signature, String[] exceptions) {
                MethodVisitor delegate = super.visitMethod(access, name, descriptor,
                        signature, exceptions);
                if (name.startsWith("<")) return delegate;
                // Local slot 0 must be this handler, including in a static
                // helper with an explicit InitialHandler first argument.
                boolean instance = (access & ACC_STATIC) == 0;
                if (!instance && !descriptor.startsWith("(Lnet/md_5/bungee/connection/InitialHandler;")) {
                    return delegate;
                }
                boolean bungee = instance && "handle".equals(name)
                        && "(Lnet/md_5/bungee/protocol/packet/EncryptionResponse;)V".equals(descriptor);

                return new MethodVisitor(ASM9, delegate) {
                    @Override
                    public void visitMethodInsn(int opcode, String owner, String method,
                            String desc, boolean isInterface) {
                        // Preserve the original call. All other format strings
                        // are ignored by registerFormattedJoin, including overrides.
                        if (hasJoinedTemplate && !isInterface && "java/lang/String".equals(owner)
                                && ((opcode == INVOKESTATIC && "format".equals(method)
                                    && ("(Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;".equals(desc)
                                    || "(Ljava/util/Locale;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/String;".equals(desc)))
                                || (opcode == INVOKEVIRTUAL && "formatted".equals(method)
                                    && "([Ljava/lang/Object;)Ljava/lang/String;".equals(desc)))) {
                            super.visitInsn(DUP2);
                            super.visitVarInsn(ALOAD, 0);
                            context.invokeCallback(this, AndlineProviderSessions.class, "registerFormattedJoin");
                            context.markModified();
                        }
                        super.visitMethodInsn(opcode, owner, method, desc, isInterface);
                        if (bungee && opcode == INVOKEVIRTUAL && !isInterface
                                && "java/math/BigInteger".equals(owner)
                                && "toString".equals(method)
                                && "(I)Ljava/lang/String;".equals(desc)) {
                            // Stack before: [serverHash]. Preserve it for the
                            // original URLEncoder.encode() call.
                            super.visitInsn(DUP);       // [hash, hash]
                            super.visitVarInsn(ALOAD, 0); // [hash, hash, InitialHandler]
                            super.visitInsn(SWAP);      // [hash, InitialHandler, hash]
                            context.invokeCallback(this, AndlineProviderSessions.class,
                                    "registerEncryptedHash");
                            context.markModified();
                        }
                    }
                };
            }
        });
    }

    @Override
    public String toString() {
        return "ANDLINE Bungee encrypted-session provider route";
    }
}
