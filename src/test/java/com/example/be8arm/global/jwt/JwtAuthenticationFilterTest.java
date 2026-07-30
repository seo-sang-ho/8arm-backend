package com.example.be8arm.global.jwt;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.List;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UsernameNotFoundException;

import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.global.security.UserPrincipal;

import jakarta.servlet.FilterChain;
import jakarta.servlet.http.HttpServletResponse;

@ExtendWith(MockitoExtension.class)
class JwtAuthenticationFilterTest {
	@Mock
	private JwtTokenProvider jwtTokenProvider;
	@Mock
	private FilterChain filterChain;

	@AfterEach
	void clearSecurityContext() {
		SecurityContextHolder.clearContext();
	}

	@Test
	void deletedMemberAuthenticationClearsContextAndStopsWithUnauthorized() throws Exception {
		MockHttpServletRequest request = new MockHttpServletRequest();
		MockHttpServletResponse response = new MockHttpServletResponse();
		when(jwtTokenProvider.resolveAccessToken(request)).thenReturn("stale-access");
		when(jwtTokenProvider.resolveRefreshToken(request)).thenReturn("stale-refresh");
		when(jwtTokenProvider.validateToken("stale-access")).thenReturn(true);
		when(jwtTokenProvider.getAuthentication(
			eq("stale-access"), eq("stale-refresh"), any()))
			.thenThrow(new UsernameNotFoundException("deleted"));
		SecurityContextHolder.getContext().setAuthentication(authentication(99L));

		new JwtAuthenticationFilter(jwtTokenProvider)
			.doFilter(request, response, filterChain);

		assertThat(response.getStatus()).isEqualTo(HttpServletResponse.SC_UNAUTHORIZED);
		assertThat(SecurityContextHolder.getContext().getAuthentication()).isNull();
		verify(filterChain, never()).doFilter(request, response);
	}

	private UsernamePasswordAuthenticationToken authentication(long memberId) {
		Member member = Member.builder()
			.id(memberId)
			.username("member" + memberId)
			.password("{noop}Password1!")
			.build();
		UserPrincipal principal = new UserPrincipal(
			member, List.of(new SimpleGrantedAuthority("ROLE_USER")));
		return new UsernamePasswordAuthenticationToken(
			principal, "", principal.getAuthorities());
	}
}
