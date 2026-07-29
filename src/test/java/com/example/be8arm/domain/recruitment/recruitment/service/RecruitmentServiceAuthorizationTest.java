package com.example.be8arm.domain.recruitment.recruitment.service;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.util.Optional;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.security.access.AccessDeniedException;

import com.example.be8arm.domain.member.member.entity.Member;
import com.example.be8arm.domain.recruitment.recruitment.dto.RecruitmentCreateRequestDto;
import com.example.be8arm.domain.recruitment.recruitment.entity.Recruitment;
import com.example.be8arm.domain.recruitment.recruitment.repository.RecruitmentRepository;

@ExtendWith(MockitoExtension.class)
class RecruitmentServiceAuthorizationTest {

	@Mock
	private RecruitmentRepository recruitmentRepository;
	@InjectMocks
	private RecruitmentService recruitmentService;

	private Member member(long id) {
		return Member.builder()
			.id(id)
			.username("member" + id)
			.password("{noop}password")
			.build();
	}

	private Recruitment recruitment(Member owner) {
		return Recruitment.builder()
			.id(7L)
			.member(owner)
			.title("original")
			.build();
	}

	@Test
	void nonOwnerCannotUpdateRecruitment() {
		Member owner = member(1L);
		Member actor = member(2L);
		when(recruitmentRepository.findById(7L))
			.thenReturn(Optional.of(recruitment(owner)));

		assertThatThrownBy(() -> recruitmentService.updateRecruitment(
			7L, actor, RecruitmentCreateRequestDto.builder().title("changed").build()))
			.isInstanceOf(AccessDeniedException.class);

		verify(recruitmentRepository, never()).save(any());
	}

	@Test
	void nonOwnerCannotDeleteRecruitment() {
		Member owner = member(1L);
		Member actor = member(2L);
		when(recruitmentRepository.findById(7L))
			.thenReturn(Optional.of(recruitment(owner)));

		assertThatThrownBy(() -> recruitmentService.deleteRecruitment(actor, 7L))
			.isInstanceOf(AccessDeniedException.class);

		verify(recruitmentRepository, never()).delete(any());
	}

	@Test
	void ownerCanUpdateRecruitment() {
		Member owner = member(1L);
		Recruitment existing = recruitment(owner);
		when(recruitmentRepository.findById(7L)).thenReturn(Optional.of(existing));

		recruitmentService.updateRecruitment(
			7L, owner, RecruitmentCreateRequestDto.builder().title("changed").build());

		assertThat(existing.getTitle()).isEqualTo("changed");
		verify(recruitmentRepository).save(existing);
	}

	@Test
	void ownerCanDeleteRecruitment() {
		Member owner = member(1L);
		Recruitment existing = recruitment(owner);
		when(recruitmentRepository.findById(7L)).thenReturn(Optional.of(existing));

		recruitmentService.deleteRecruitment(owner, 7L);

		verify(recruitmentRepository).delete(existing);
	}
}
