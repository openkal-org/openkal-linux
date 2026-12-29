import java.nio.file.*;

public class Names {
    public static void main(String[] a) throws Exception {
        System.out.println(Path.of("").toAbsolutePath() + " " + Files.exists(Path.of("/usr/bin")));
        var p = new ProcessBuilder("sh", "-c", "echo of a shell; exit 4").start();
        System.out.print(new String(p.getInputStream().readAllBytes())); System.out.println(p.waitFor());
        Files.writeString(Path.of("t"), "text"); Files.move(Path.of("t"), Path.of("u"), StandardCopyOption.ATOMIC_MOVE); System.out.println(Files.readString(Path.of("u")));
        var t = new Thread[32];
        for (int i = 0; i < t.length; i++) { t[i] = new Thread(() -> { try { for (int k = 0; k < 500; k++) Files.size(Path.of("u")); } catch (Exception e) { System.out.println(e); } }); t[i].start(); }
        for (var x : t) x.join();
        System.gc(); System.out.println("done");
    }
}
