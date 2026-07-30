package com.example.be8arm.global.config.security;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.authentication;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.lang.reflect.Method;
import java.util.Arrays;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.WebMvcTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Import;
import org.springframework.data.jpa.mapping.JpaMetamodelMappingContext;
import org.springframework.http.MediaType;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.example.be8arm.domain.chat.chatMessage.service.ChatMessageService;
import com.example.be8arm.domain.chat.chatRoom.controller.ChatRoomController;
import com.example.be8arm.domain.chat.chatRoom.service.ChatRoomService;
import com.example.be8arm.domain.file.auth.controller.fileController;
import com.example.be8arm.domain.file.auth.service.AwsAuthService;
import com.example.be8arm.domain.member.member.controller.MemberController;
import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.domain.member.member.service.MemberService;
import com.example.be8arm.domain.recruitment.recruitment.controller.RecruitmentController;
import com.example.be8arm.domain.recruitment.recruitment.service.RecruitmentService;
import com.example.be8arm.global.jwt.JwtToken;
import com.example.be8arm.global.jwt.JwtTokenProvider;
import com.example.be8arm.global.security.UserPrincipal;

import io.swagger.v3.oas.annotations.responses.ApiResponse;
import jakarta.servlet.http.Cookie;

@WebMvcTest(controllers = {
    MemberController.class,
    RecruitmentController.class,
    ChatRoomController.class,
    fileController.class
})
@Import(SecurityConfig.class)
@TestPropertySource(properties = "custom.front.baseUrl=http://localhost:3000")
class SecurityConfigTest {
    @Autowired
    private MockMvc mockMvc;

    @MockBean
    private JwtTokenProvider jwtTokenProvider;
    @MockBean
    private MemberService memberService;
    @MockBean
    private RecruitmentService recruitmentService;
    @MockBean
    private ChatRoomService chatRoomService;
    @MockBean
    private ChatMessageService chatMessageService;
    @MockBean
    private AwsAuthService awsAuthService;
    @MockBean
    private JpaMetamodelMappingContext jpaMetamodelMappingContext;

    @Test
    void registrationAndLoginArePublic() throws Exception {
        when(memberService.logIn(any(), any(), any())).thenReturn(
            JwtToken.builder().accessToken("test-access").refreshToken("test-refresh").build());

        mockMvc.perform(post("/api/members/join")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"username":"member01","password":"Password1!","checkPassword":"Password1!"}
                    """))
            .andExpect(status().isOk());

        mockMvc.perform(post("/api/members/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"username":"member01","password":"Password1!"}
                    """))
            .andExpect(status().isOk());
    }

    @Test
    void recruitmentListAndDetailArePublic() throws Exception {
        mockMvc.perform(get("/api/recruitments/list"))
            .andExpect(status().isOk());
        mockMvc.perform(get("/api/recruitments/list/1"))
            .andExpect(status().isOk());
    }

    @Test
    void protectedEndpointsRejectAnonymousRequests() throws Exception {
        mockMvc.perform(post("/api/recruitments/write")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/chat/room/1/messages"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/file/upload/url").param("prefix", "profiles"))
            .andExpect(status().isUnauthorized());
        mockMvc.perform(get("/api/members/info"))
            .andExpect(status().isUnauthorized());
    }

    @Test
    void authenticatedMemberCanReachProtectedEndpoint() throws Exception {
        mockMvc.perform(post("/api/recruitments/write")
                .with(authentication(memberAuthentication(1L)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isOk());
    }

    @Test
    void staleJwtForDeletedMemberReturnsUnauthorized() throws Exception {
        when(jwtTokenProvider.resolveAccessToken(any())).thenReturn("stale-access");
        when(jwtTokenProvider.resolveRefreshToken(any())).thenReturn("stale-refresh");
        when(jwtTokenProvider.validateToken("stale-access")).thenReturn(true);
        when(jwtTokenProvider.getAuthentication(
            eq("stale-access"), eq("stale-refresh"), any()))
            .thenThrow(new UsernameNotFoundException("deleted"));

        mockMvc.perform(get("/api/chat/room/1/messages")
                .cookie(new Cookie("AccessToken", "stale-access")))
            .andExpect(status().isUnauthorized());

        verify(chatMessageService, never())
            .findMessagesBeforeId(anyLong(), anyLong(), any(), anyInt(), anyInt());
    }

    @Test
    void authenticatedNonMemberChatWriteReturnsForbidden() throws Exception {
        doThrow(new AccessDeniedException("denied"))
            .when(chatMessageService).writeAndSend(10L, "member2", "message", "created", 2L);

        mockMvc.perform(post("/api/chat/room/10/write")
                .with(authentication(memberAuthentication(2L)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"content":"message"}
                    """))
            .andExpect(status().isForbidden());
    }

    @Test
    void authenticatedNonMemberRoomInfoReturnsForbidden() throws Exception {
        when(chatRoomService.existsById(10L)).thenReturn(true);
        doThrow(new AccessDeniedException("denied"))
            .when(chatRoomService).requireMembership(2L, 10L);

        mockMvc.perform(get("/api/chat/room/10")
                .with(authentication(memberAuthentication(2L))))
            .andExpect(status().isForbidden());

        verify(chatRoomService, never())
            .findChatRoomMemberByChatRoomIdAndMemberId(2L, 10L);
    }

    @Test
    void authenticatedNonMemberExitReturnsForbidden() throws Exception {
        doThrow(new AccessDeniedException("denied"))
            .when(chatRoomService).requireMembership(2L, 10L);

        mockMvc.perform(delete("/api/chat/room/exit/10")
                .with(authentication(memberAuthentication(2L))))
            .andExpect(status().isForbidden());

        verify(chatMessageService, never()).writeAndSend(
            anyLong(), any(), any(), any(), anyLong());
        verify(chatRoomService, never())
            .deleteChatRoomByMemberIdAndChatRoomId(2L, 10L);
    }

    @Test
    void authenticatedNonMemberRenameReturnsForbidden() throws Exception {
        doThrow(new AccessDeniedException("denied"))
            .when(chatRoomService).requireMembership(2L, 10L);

        mockMvc.perform(patch("/api/chat/room/modify/10")
                .with(authentication(memberAuthentication(2L)))
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {"chatRoomName":"private"}
                    """))
            .andExpect(status().isForbidden());

        verify(chatRoomService, never())
            .modifyChatRoomName(2L, 10L, "private");
    }

    @Test
    void renameDocumentationUsesForbiddenResponse() throws Exception {
        Method method = ChatRoomController.class.getMethod(
            "modifyChatRoomName", Long.class, UserPrincipal.class,
            com.example.be8arm.domain.chat.chatRoom.controller.request.ModifyRequestBody.class);

        assertThat(Arrays.stream(method.getAnnotationsByType(ApiResponse.class))
            .anyMatch(response -> response.responseCode().equals("403"))).isTrue();
    }

    private UsernamePasswordAuthenticationToken memberAuthentication(long memberId) {
        Member member = Member.builder()
            .id(memberId)
            .username("member" + memberId)
            .name("member" + memberId)
            .password("{noop}Password1!")
            .build();
        UserPrincipal principal = new UserPrincipal(
            member, List.of(new SimpleGrantedAuthority("ROLE_USER")));
        return new UsernamePasswordAuthenticationToken(
            principal, "", principal.getAuthorities());
    }
}
