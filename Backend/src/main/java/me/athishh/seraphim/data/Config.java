package me.athishh.seraphim.data;

import org.yaml.snakeyaml.DumperOptions;
import org.yaml.snakeyaml.Yaml;

import java.io.*;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

@SuppressWarnings("unchecked")
public class Config {
    private final File file;
    private Map<String, Object> yamlData;

    public Config(String filePath) throws IOException {
        this.file = new File(filePath);
        if (!file.exists()) {
            boolean fileCreated = file.createNewFile();
            if (!fileCreated) {
                throw new IOException("Could not create config file: " + filePath);
            }
            initializeYamlData();
            save();
        } else {
            load();
        }
    }

    private void initializeYamlData() {
        yamlData = new LinkedHashMap<>();
        yamlData.put("previousChecksums", new ArrayList<String>());
    }

    private void load() throws FileNotFoundException {
        Yaml yaml = new Yaml();
        yamlData = yaml.load(new FileInputStream(file));
        if (yamlData == null) {
            initializeYamlData();
        }
    }

    public void save() throws IOException {
        DumperOptions options = new DumperOptions();
        options.setDefaultFlowStyle(DumperOptions.FlowStyle.BLOCK);
        Yaml yaml = new Yaml(options);
        FileWriter writer = new FileWriter(file);
        yaml.dump(yamlData, writer);
    }

    public List<String> getPreviousChecksums() {
        return (List<String>) yamlData.get("previousChecksums");
    }

    public void addToPreviousChecksums(String checksum) throws IOException {
        List<String> previousChecksums = getPreviousChecksums();
        if (previousChecksums.contains(checksum)) {
            return;
        }
        previousChecksums.add(checksum);
        save();
    }
}