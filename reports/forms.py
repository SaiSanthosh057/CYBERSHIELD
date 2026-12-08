from django import forms

from .models import ThreatReport


class ThreatReportForm(forms.ModelForm):

    class Meta:
        model = ThreatReport

        fields = [
            "title",
            "description",
            "category",
            "severity",
            "affected_url",
            "affected_ip",
            "evidence"
        ]

        widgets = {

            "title": forms.TextInput(
                attrs={
                    "class": "form-control",
                    "placeholder": "Enter threat title",
                }
            ),

            "description": forms.Textarea(
                attrs={
                    "class": "form-control",
                    "rows": 6,
                    "placeholder": (
                        "Describe the threat or incident "
                        "in detail..."
                    ),
                }
            ),

            "category": forms.Select(
                attrs={
                    "class": "form-select",
                }
            ),

            "severity": forms.Select(
                attrs={
                    "class": "form-select",
                }
            ),

            "affected_url": forms.URLInput(
                attrs={
                    "class": "form-control",
                    "placeholder": "https://example.com",
                }
            ),

            "affected_ip": forms.TextInput(
                attrs={
                    "class": "form-control",
                    "placeholder": "192.168.1.1",
                }
            ),

            "evidence": forms.FileInput(
                attrs={
                    "class": "form-control",
                    "accept": "image/*,.pdf,.txt,.doc,.docx",
                }
            ),

        }

    def clean_evidence(self):

        evidence = self.cleaned_data.get("evidence")

        if evidence:

            max_size = 5 * 1024 * 1024

            if evidence.size > max_size:
                raise forms.ValidationError(
                    "Evidence file must be smaller than 5 MB."
                )

        return evidence

class ThreatReportUpdateForm(forms.ModelForm):

    class Meta:
        model = ThreatReport

        fields = [
            "status",
            "investigated_by",
            "investigation_notes",
        ]

        widgets = {

            "status": forms.Select(
                attrs={
                    "class": "form-select",
                }
            ),
            "investigated_by": forms.Select(
             attrs={
                       "class": "form-select",
                    }
            ),

            "investigation_notes": forms.Textarea(
                attrs={
                    "class": "form-control",
                    "rows": 6,
                    "placeholder": (
                        "Enter investigation findings, "
                        "actions taken, and resolution details..."
                    ),
                }
            ),
        }


from django import forms
from .models import InvestigationNote


class InvestigationNoteForm(forms.ModelForm):
    class Meta:
        model = InvestigationNote
        fields = ["note"]

        widgets = {
            "note": forms.Textarea(attrs={
                "class": "form-control",
                "rows": 4,
                "placeholder": (
                    "Enter investigation findings..."
                ),
                "maxlength": 5000,
            }),
        }

    def clean_note(self):
        note = self.cleaned_data["note"].strip()

        if not note:
            raise forms.ValidationError(
                "Investigation notes cannot be empty."
            )

        if len(note) > 5000:
            raise forms.ValidationError(
                "Notes cannot exceed 5000 characters."
            )

        return note



from django import forms
from .models import RiskAssessment


class RiskAssessmentForm(forms.ModelForm):
    class Meta:
        model = RiskAssessment
        fields = ["likelihood", "impact", "rationale"]

        widgets = {
            "likelihood": forms.Select(
                choices=[
                    (1, "1 - Rare"),
                    (2, "2 - Unlikely"),
                    (3, "3 - Possible"),
                    (4, "4 - Likely"),
                    (5, "5 - Almost Certain"),
                ],
                attrs={"class": "form-select"}
            ),
            "impact": forms.Select(
                choices=[
                    (1, "1 - Negligible"),
                    (2, "2 - Minor"),
                    (3, "3 - Moderate"),
                    (4, "4 - Major"),
                    (5, "5 - Severe"),
                ],
                attrs={"class": "form-select"}
            ),
            "rationale": forms.Textarea(
                attrs={
                    "class": "form-control",
                    "rows": 4,
                    "maxlength": 2000,
                    "placeholder": (
                        "Explain why you selected this risk level..."
                    )
                }
            ),
        }

    def clean_likelihood(self):
        value = self.cleaned_data["likelihood"]
        if value not in range(1, 6):
            raise forms.ValidationError(
                "Likelihood must be between 1 and 5."
            )
        return value

    def clean_impact(self):
        value = self.cleaned_data["impact"]
        if value not in range(1, 6):
            raise forms.ValidationError(
                "Impact must be between 1 and 5."
            )
        return value

    def clean_rationale(self):
        value = self.cleaned_data["rationale"].strip()

        if not value:
            raise forms.ValidationError(
                "Please explain your risk assessment."
            )

        return value
