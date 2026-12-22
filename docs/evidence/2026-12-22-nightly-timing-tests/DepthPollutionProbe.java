package io.github.emindeniz99.applepurchasereceiptverifier;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.lang.reflect.Method;

/**
 * Runs WorstCaseDepthCostTest.theFloorGrowsLinearlyWithNestingDepth, then
 * reads bytes through FilterInputStream.read() and read(byte[], int, int)
 * over several InputStream types, to widen the type profile of the calls
 * BouncyCastle's nested streams make per byte and per level, then runs the
 * test again. "clean" skips the middle step. A question that answered no:
 * see the note. Usage: DepthPollutionProbe pollute|clean [runs-after]
 */
public final class DepthPollutionProbe {

    /** InputStream subclasses that only exist to widen a call site's type profile. */
    static final class A extends InputStream {
        int n;

        @Override
        public int read() {
            return n++ & 0x7f;
        }
    }

    static final class B extends InputStream {
        int n;

        @Override
        public int read() {
            return (n += 3) & 0x7f;
        }
    }

    static final class C extends InputStream {
        int n;

        @Override
        public int read() {
            return (n ^= 0x55) & 0x7f;
        }
    }

    public static void main(String[] args) throws Exception {
        boolean pollute = args.length > 0 && args[0].equals("pollute");
        int after = args.length > 1 ? Integer.parseInt(args[1]) : 1;
        Object test = construct();
        Method floor = WorstCaseDepthCostTest.class.getDeclaredMethod("theFloorGrowsLinearlyWithNestingDepth");
        floor.setAccessible(true);
        System.out.println("-- before");
        invoke(floor, test);
        if (pollute) {
            long sum = 0;
            for (int round = 0; round < 20; round++) {
                InputStream[] sources = {
                    new ByteArrayInputStream(new byte[1 << 20]),
                    new A(),
                    new B(),
                    new C(),
                    new SequenceInputStream(new ByteArrayInputStream(new byte[1 << 19]), new A()),
                    new DataInputStream(new B())
                };
                byte[] buffer = new byte[64];
                for (InputStream source : sources) {
                    DataInputStream in = new DataInputStream(source);
                    for (int i = 0; i < 200_000; i++) {
                        sum += in.read();
                    }
                    // FilterInputStream.read(byte[], int, int), not overridden here.
                    java.io.FilterInputStream filter = new java.io.FilterInputStream(source) {};
                    for (int i = 0; i < 20_000; i++) {
                        sum += filter.read(buffer, 0, buffer.length);
                    }
                    for (int i = 0; i < 20_000; i++) {
                        sum += source.read(buffer, 0, 1 + (i & 31));
                    }
                }
            }
            System.out.println("-- polluted FilterInputStream.read() (" + sum + ")");
        }
        for (int i = 0; i < after; i++) {
            System.out.println("-- after " + (i + 1));
            invoke(floor, test);
        }
    }

    private static Object construct() throws Exception {
        java.lang.reflect.Constructor<WorstCaseDepthCostTest> c = WorstCaseDepthCostTest.class.getDeclaredConstructor();
        c.setAccessible(true);
        return c.newInstance();
    }

    private static void invoke(Method floor, Object test) throws Exception {
        try {
            floor.invoke(test);
            System.out.println("   passed");
        } catch (java.lang.reflect.InvocationTargetException e) {
            System.out.println("   FAILED: " + e.getCause().getMessage());
        }
    }

}
