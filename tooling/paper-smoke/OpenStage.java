import me.athishh.seraphim.BytesLoader;
import java.nio.file.Files;
import java.nio.file.Path;

public class OpenStage {
    public static void main(String[] args) throws Exception {
        try {
            ClassLoader loader = BytesLoader.open(OpenStage.class.getClassLoader(), Files.readAllBytes(Path.of(args[0])));
            Class<?> type = Class.forName("com.seraphim.runtime.pre.bootstrap.RuntimeEntry", true, loader);
            System.out.println("defined " + type.getName());
        } catch (Throwable failure) {
            failure.printStackTrace(System.out);
        }
    }
}
