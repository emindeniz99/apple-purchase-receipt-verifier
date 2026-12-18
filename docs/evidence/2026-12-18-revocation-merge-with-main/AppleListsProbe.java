import io.github.emindeniz99.applepurchasereceiptverifier.Config;
import io.github.emindeniz99.applepurchasereceiptverifier.Verifier;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.List;

/** Builds a Verifier with the default roots around the lists named on the command line. */
public class AppleListsProbe {
    public static void main(String[] args) throws Exception {
        System.out.println(new org.bouncycastle.jce.provider.BouncyCastleProvider().getInfo());
        List<byte[]> lists = new ArrayList<>();
        for (String arg : args) {
            lists.add(Files.readAllBytes(Paths.get(arg)));
        }
        try {
            Verifier verifier = Verifier.create(Config.builder().revocationLists(lists).build());
            System.out.println("builds; revocationValidUntil " + verifier.revocationValidUntil() + "; urls " + verifier.revocationUrls());
        } catch (RuntimeException e) {
            System.out.println("refused (" + e.getMessage() + ")");
        }
    }
}
