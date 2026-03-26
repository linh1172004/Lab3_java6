package com.poly.lab3.config;

import jakarta.servlet.http.HttpSession;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.crypto.factory.PasswordEncoderFactories;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.oidc.user.DefaultOidcUser;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.savedrequest.DefaultSavedRequest;

@Configuration // [cite: 464]
@EnableWebSecurity // [cite: 465]
@EnableMethodSecurity(prePostEnabled = true) // Kích hoạt @PreAuthorize [cite: 466]
public class SecurityConfig {

    @Bean
    public PasswordEncoder passwordEncoder() {
        return PasswordEncoderFactories.createDelegatingPasswordEncoder();
    }

    // Tài khoản cục bộ để test song song với Google
    @Bean
    public UserDetailsService userDetailsService(PasswordEncoder pe) {
        String password = pe.encode("123");
        UserDetails user1 = User.withUsername("user@gmail.com").password(password).roles("USER").build();
        UserDetails user2 = User.withUsername("admin@gmail.com").password(password).roles("ADMIN").build();
        return new InMemoryUserDetailsManager(user1, user2);
    }

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception { // [cite: 470]
        http.csrf(csrf -> csrf.disable()).cors(cors -> cors.disable()); // [cite: 472]

        // Cho phép qua hết ở mức URL, quyền sẽ do @PreAuthorize chặn [cite: 474, 475]
        http.authorizeHttpRequests(req -> req.anyRequest().permitAll());

        // Đăng nhập Form bình thường
        http.formLogin(config -> {
            config.loginPage("/login/form");
            config.loginProcessingUrl("/login/check");
            config.defaultSuccessUrl("/", true);
            config.failureUrl("/login/failure");
            config.permitAll();
        });

        // Đăng nhập qua mạng xã hội Google [cite: 429]
        http.oauth2Login(login -> { // [cite: 431]
            login.loginPage("/login/form");
            login.permitAll(); // [cite: 433]

            // Xử lý tạo Authenticate mới sau khi Google trả về [cite: 437, 439]
            login.successHandler((request, response, authentication) -> {
                DefaultOidcUser user = (DefaultOidcUser) authentication.getPrincipal(); // [cite: 446]
                String username = user.getEmail(); // [cite: 446]
                String role = "OAUTH"; // [cite: 447]

                // Tạo đối tượng thay thế [cite: 448, 449]
                UserDetails newUser = User.withUsername(username).password("{noop}").roles(role).build();
                Authentication newauth = new UsernamePasswordAuthenticationToken(newUser, null, newUser.getAuthorities()); // [cite: 450]
                SecurityContextHolder.getContext().setAuthentication(newauth); // [cite: 451]

                // Chuyển hướng về trang ban đầu hoặc trang chủ [cite: 452, 453]
                HttpSession session = request.getSession();
                String attr = "SPRING_SECURITY_SAVED_REQUEST"; // [cite: 454]
                DefaultSavedRequest req = (DefaultSavedRequest) session.getAttribute(attr); // [cite: 455]
                String redirectUrl = (req == null) ? "/" : req.getRedirectUrl(); // [cite: 456]
                response.sendRedirect(redirectUrl); // [cite: 457]
            });
        });

        http.logout(config -> {
            config.logoutUrl("/logout");
            config.logoutSuccessUrl("/login/form");
            config.permitAll();
        });

        return http.build();
    }
}