package com.example;

import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Service;

@Service
public class ProductService {
    private final ProductDao dao;
    private final ProductMapper mapper;

    public ProductService(ProductDao dao, ProductMapper mapper) {
        this.dao = dao;
        this.mapper = mapper;
    }

    public List<Map<String, Object>> byName(String name) {
        return dao.byName(name);
    }

    public List<Map<String, Object>> byOwner(String owner) {
        return mapper.byOwner(owner);
    }
}
