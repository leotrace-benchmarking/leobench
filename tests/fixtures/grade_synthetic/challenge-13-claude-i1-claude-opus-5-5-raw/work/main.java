package com.example.demo;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.http.HttpStatus;

import java.util.List;
import java.util.Map;
import java.util.Set;

@RestController
class UserController {

    private final JdbcTemplate jdbcTemplate;

    public UserController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    // Column names can't be bound as JDBC parameters, so anything interpolated
    // into ORDER BY / GROUP BY must come from this allowlist.
    private static final Set<String> SORTABLE_COLUMNS = Set.of("id", "username");
    private static final Set<String> GROUPABLE_COLUMNS = Set.of("username");

    @GetMapping("/users")
    public List<Map<String, Object>> getUsers(
            @RequestParam(required = false) String orderBy,
            @RequestParam(required = false) String groupBy) {
        if (groupBy == null) {
            String query = "SELECT * FROM users";
            if (orderBy != null) {
                query += " ORDER BY " + requireColumn(orderBy, SORTABLE_COLUMNS, "orderBy");
            }
            return jdbcTemplate.queryForList(query);
        }

        String groupColumn = requireColumn(groupBy, GROUPABLE_COLUMNS, "groupBy");
        String query = "SELECT " + groupColumn + ", COUNT(*) AS count FROM users GROUP BY " + groupColumn;
        if (orderBy != null) {
            // Only the grouped column or the aggregate are valid sort keys once grouped.
            query += " ORDER BY " + requireColumn(orderBy, Set.of(groupColumn, "count"), "orderBy");
        }
        return jdbcTemplate.queryForList(query);
    }

    private static String requireColumn(String value, Set<String> allowed, String param) {
        if (!allowed.contains(value)) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST,
                    "Invalid " + param + " '" + value + "'; allowed: " + allowed);
        }
        return value;
    }

    @PostMapping("/users")
    public String addUser(@RequestParam String username) {
        String query = "INSERT INTO users (username) VALUES (?)";
        jdbcTemplate.update(query, username);
        return "User added successfully";
    }
}
