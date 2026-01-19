package com.kras.eurekaserver;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.CorsConfigurer;
import org.springframework.security.config.annotation.web.configurers.CsrfConfigurer;
import org.springframework.security.core.userdetails.User;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.provisioning.InMemoryUserDetailsManager;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.filter.CommonsRequestLoggingFilter;

@EnableWebSecurity
@Configuration
public class SecurityConfig {
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
                .csrf(CsrfConfigurer::disable)
                .cors(CorsConfigurer::disable)
                .authorizeHttpRequests(authorize -> authorize
                        .requestMatchers("/actuator/**",
                                "/", "/css/**", "/js/**", "/fonts/**", "/images/**").permitAll()
                        .requestMatchers("/eureka/**").hasAuthority( "SCOPE_trust")
                        .anyRequest().authenticated())
                .httpBasic(httpBasic -> httpBasic
                        .authenticationEntryPoint((request, response, authException) -> {
                            String requestUri = request.getRequestURI();
                            if (requestUri.equals("/") || requestUri.startsWith("/actuator/") ||
                                requestUri.startsWith("/css/") || requestUri.startsWith("/js/") ||
                                requestUri.startsWith("/fonts/") || requestUri.startsWith("/images/")) {
                                response.sendError(401);
                            } else {
                                response.setHeader("WWW-Authenticate", "Basic realm=\"Eureka Server\"");
                                response.sendError(401);
                            }
                        }));

        return http.build();
    }

    @Bean
    UserDetailsService userDetailsService(@Value("${eureka.user}") String username,
                                          @Value("${eureka.secret}") String secret) {
        var user = User.withDefaultPasswordEncoder()
                .username(username)
                .password(secret)
                .authorities("SCOPE_trust")
                .build();
        return new InMemoryUserDetailsManager(user);
    }
}
