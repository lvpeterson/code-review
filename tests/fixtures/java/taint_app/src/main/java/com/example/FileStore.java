package com.example;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.zip.ZipEntry;
import java.util.zip.ZipInputStream;
import org.springframework.stereotype.Component;

@Component
public class FileStore {
    private static final Path BASE = Path.of("/srv/files");

    public byte[] read(String name) throws IOException {
        return Files.readAllBytes(BASE.resolve(name)); // sink: path
    }

    public void unpack(InputStream upload) throws IOException {
        try (ZipInputStream zip = new ZipInputStream(upload)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                Path target = BASE.resolve(entry.getName());
                try (OutputStream out = Files.newOutputStream(target)) { // sink: zip
                    zip.transferTo(out);
                }
            }
        }
    }
}
