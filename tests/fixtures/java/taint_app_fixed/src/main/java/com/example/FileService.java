package com.example;

import java.io.IOException;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

@Service
public class FileService {
    private final FileStore store;

    public FileService(FileStore store) {
        this.store = store;
    }

    public byte[] read(String name) throws IOException {
        return store.read(name);
    }

    public void importArchive(MultipartFile file) throws IOException {
        store.unpack(file.getInputStream());
    }
}
