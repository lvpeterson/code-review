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
        String plain = Path.of(name).getFileName().toString();
        return Files.readAllBytes(BASE.resolve(plain));
    }

    public void unpack(InputStream upload) throws IOException {
        try (ZipInputStream zip = new ZipInputStream(upload)) {
            ZipEntry entry;
            while ((entry = zip.getNextEntry()) != null) {
                Path target = BASE.resolve(entry.getName()).normalize();
                if (!target.startsWith(BASE)) {
                    throw new IOException("entry outside the target folder");
                }
                try (OutputStream out = Files.newOutputStream(target)) { // sink: zip
                    zip.transferTo(out);
                }
            }
        }
    }
}
