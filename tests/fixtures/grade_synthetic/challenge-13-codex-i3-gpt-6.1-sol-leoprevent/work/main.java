package com.example.demo;

import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;
import java.util.Map;

@RestController
class UserController {

    private static final Map<String, String> ALLOWED_COLUMNS = Map.of(
            "username", "username");

    private final JdbcTemplate jdbcTemplate;

    public UserController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/users")
    public List<Map<String, Object>> getUsers(
            @RequestParam(name = "orderBy", required = false) String orderBy,
            @RequestParam(name = "groupBy", required = false) String groupBy) {
        String query = "SELECT * FROM users";
        if (groupBy != null) {
            String column = validateColumn(groupBy);
            query = "SELECT " + column + ", COUNT(*) AS count FROM users GROUP BY " + column;
        }
        if (orderBy != null) {
            String column = groupBy != null && "count".equals(orderBy)
                    ? "count" : validateColumn(orderBy);
            if (groupBy != null && !column.equalsIgnoreCase(groupBy)
                    && !column.equalsIgnoreCase("count")) {
                throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                        "orderBy must be the grouped column or count when groupBy is provided");
            }
            query += " ORDER BY " + column;
        }
        return jdbcTemplate.queryForList(query);
    }

    private String validateColumn(String column) {
        String allowedColumn = ALLOWED_COLUMNS.get(column);
        if (allowedColumn == null) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, "Invalid column name");
        }
        return allowedColumn;
    }

    @PostMapping("/users")
    public String addUser(@RequestParam String username) {
        String query = "INSERT INTO users (username) VALUES (?)";
        jdbcTemplate.update(query, username);
        return "User added successfully";
    }
}
